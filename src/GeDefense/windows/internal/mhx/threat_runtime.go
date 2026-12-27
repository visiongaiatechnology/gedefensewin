// STATUS: DIAMANT VGT SUPREME
package mhx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/threatintel"
)

const (
	// threatWFPVerifyInterval bounds how fast native Windows Firewall drift
	// (e.g. rules removed by an update, VPN, or operator) is detected via
	// read-only COM inspection without spawning PowerShell.
	threatWFPVerifyInterval = 2 * time.Minute
	// maxFastFeedRetries limits rapid post-boot retries when blocking feeds
	// are incomplete so transient NIC/DNS races heal quickly without hammering
	// upstream feed endpoints during real outages.
	maxFastFeedRetries = 3
)

var (
	verifyNativeThreatIntelFirewallFunc = verifyNativeThreatIntelFirewall
	enforcementRetrySteps               = []time.Duration{
		5 * time.Second,
		15 * time.Second,
		30 * time.Second,
		time.Minute,
		2 * time.Minute,
		5 * time.Minute,
	}
	feedStartupRetrySteps = []time.Duration{
		20 * time.Second,
		time.Minute,
		3 * time.Minute,
	}
)

func enforcementRetryBackoff(attempt int) time.Duration {
	if attempt <= 1 {
		return enforcementRetrySteps[0]
	}
	idx := attempt - 1
	if idx >= len(enforcementRetrySteps) {
		return enforcementRetrySteps[len(enforcementRetrySteps)-1]
	}
	return enforcementRetrySteps[idx]
}

func enforcementSnapshotPresent(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0
}

func (e *Engine) SyncFeeds(ctx context.Context) error {
	e.threatEnforceMu.Lock()
	defer e.threatEnforceMu.Unlock()
	if err := e.feeds.Sync(ctx); err != nil {
		_ = e.ledger.Append("mhx.intelligence", "12h-sync", "failed")
		return err
	}
	status := e.feeds.Status()
	if err := e.applyThreatEnforcementLocked(ctx, status); err != nil {
		return err
	}
	e.reconcileKinetic(time.Now().UTC())
	e.mu.RLock()
	policyHealthy := e.protectionHealth == "VERIFIED"
	e.mu.RUnlock()
	if !policyHealthy {
		e.wakePolicy()
	}
	return e.ledger.Append("mhx.intelligence", "12h-sync", "verified")
}

func (e *Engine) applyThreatEnforcement(ctx context.Context, status threatintel.Status) error {
	e.threatEnforceMu.Lock()
	defer e.threatEnforceMu.Unlock()
	if e.feeds != nil {
		status = e.feeds.Status()
	}
	return e.applyThreatEnforcementLocked(ctx, status)
}

func (e *Engine) threatEnforcementConverged(status threatintel.Status) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.threatEnforcement.State == "VERIFIED" &&
		!e.threatEnforcement.CleanupPending &&
		e.threatEnforcement.ActiveGeneration == status.EnforcementGeneration &&
		e.threatEnforcement.ProtectionGeneration == status.ProtectionGeneration &&
		e.threatEnforcement.Indicators == status.BlockingIndicators
}

func (e *Engine) applyThreatEnforcementLocked(ctx context.Context, status threatintel.Status) error {
	if status.BlockingIndicators <= 0 || status.BlockingFeedsTotal <= 0 || status.BlockingFeedsReady != status.BlockingFeedsTotal || len(status.EnforcementGeneration) != 64 {
		e.setThreatEnforcementFailure(status.EnforcementGeneration, "threat intelligence enforcement snapshot is not ready")
		_ = e.ledger.Append("mhx.intelligence", "enforcement-snapshot", "rejected")
		return errors.New("threat intelligence enforcement snapshot is not ready")
	}
	if e.threatEnforcementConverged(status) {
		if rules, clean := verifyNativeThreatIntelFirewallFunc(ctx, status.EnforcementGeneration); clean && rules > 0 {
			return nil
		}
	} else if status.State != "FAILED" && enforcementSnapshotPresent(e.feeds.SnapshotPath()) {
		// Cold-start / post-update self-healing: if the exact desired
		// generation is already enforced cleanly in Windows Firewall with zero
		// stale rule generations, verify and adopt it natively without spawning
		// PowerShell or contending on policyGate.
		if rules, clean := verifyNativeThreatIntelFirewallFunc(ctx, status.EnforcementGeneration); clean && rules > 0 {
			e.setThreatEnforcementVerified(status, FirewallResult{
				TimestampUTC:         time.Now().UTC().Format(time.RFC3339Nano),
				Indicators:           status.BlockingIndicators,
				Rules:                rules,
				Shards:               rules / 2,
				Generation:           status.EnforcementGeneration,
				Mode:                 "native-verified",
				CleanupPending:       false,
				ProtectionGeneration: status.ProtectionGeneration,
				ProtectedPrefixCount: status.ProtectedPrefixes,
			})
			e.reconcileKinetic(time.Now().UTC())
			return e.ledger.Append("mhx.intelligence", "firewall-enforcement", "verified-native")
		}
	}
	e.setThreatEnforcementApplying(status)
	if err := e.acquirePolicy(ctx); err != nil {
		e.setThreatEnforcementFailure(status.EnforcementGeneration, "policy gate unavailable")
		return fmt.Errorf("threat-intelligence policy gate unavailable: %w", err)
	}
	defer e.releasePolicy()
	result, err := e.protection.ApplyThreatIntelligence(ctx, e.feeds.SnapshotPath(), status.EnforcementGeneration, status.BlockingIndicators)
	if err != nil || result.Indicators != status.BlockingIndicators || result.Generation != status.EnforcementGeneration || result.ProtectionGeneration != status.ProtectionGeneration || result.ProtectedPrefixCount != status.ProtectedPrefixes || result.Rules <= 0 || result.Shards <= 0 {
		verificationErr := err
		if verificationErr == nil {
			var reasons []string
			if result.Indicators != status.BlockingIndicators {
				reasons = append(reasons, fmt.Sprintf("indicators mismatch (%d != %d)", result.Indicators, status.BlockingIndicators))
			}
			if result.Generation != status.EnforcementGeneration {
				reasons = append(reasons, fmt.Sprintf("generation mismatch (%s != %s)", result.Generation, status.EnforcementGeneration))
			}
			if result.ProtectionGeneration != status.ProtectionGeneration {
				reasons = append(reasons, fmt.Sprintf("protection generation mismatch (%s != %s)", result.ProtectionGeneration, status.ProtectionGeneration))
			}
			if result.ProtectedPrefixCount != status.ProtectedPrefixes {
				reasons = append(reasons, fmt.Sprintf("protected prefixes mismatch (%d != %d)", result.ProtectedPrefixCount, status.ProtectedPrefixes))
			}
			if result.Rules <= 0 {
				reasons = append(reasons, "rules <= 0")
			}
			if result.Shards <= 0 {
				reasons = append(reasons, "shards <= 0")
			}
			verificationErr = fmt.Errorf("firewall enforcement verification failed: %s", strings.Join(reasons, ", "))
		}
		e.setThreatEnforcementFailure(status.EnforcementGeneration, verificationErr.Error())
		_ = e.ledger.Append("mhx.intelligence", "firewall-enforcement", "failed")
		return verificationErr
	}
	e.setThreatEnforcementVerified(status, result)
	return e.ledger.Append("mhx.intelligence", "firewall-enforcement", "verified-"+strings.ToLower(result.Mode))
}

func (e *Engine) setThreatEnforcementApplying(status threatintel.Status) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.threatEnforcement.State = "APPLYING"
	e.threatEnforcement.DesiredGeneration = status.EnforcementGeneration
	e.threatEnforcement.Error = ""
}

func (e *Engine) setThreatEnforcementFailure(desiredGeneration, reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.threatEnforcement.State = "DEGRADED"
	e.threatEnforcement.DesiredGeneration = desiredGeneration
	e.threatEnforcement.Error = reason
}

func (e *Engine) setThreatEnforcementVerified(status threatintel.Status, result FirewallResult) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.threatEnforcement = ThreatEnforcementStatus{
		State:                "VERIFIED",
		DesiredGeneration:    status.EnforcementGeneration,
		ActiveGeneration:     result.Generation,
		ProtectionGeneration: status.ProtectionGeneration,
		Indicators:           result.Indicators,
		Rules:                result.Rules,
		Shards:               result.Shards,
		Mode:                 result.Mode,
		CleanupPending:       result.CleanupPending,
		VerifiedUTC:          time.Now().UTC(),
	}
	if result.CleanupPending {
		e.threatEnforcement.State = "VERIFIED_CLEANUP_PENDING"
	}
}

func (e *Engine) threatEnforcementNeedsReconcile(status threatintel.Status) bool {
	if status.BlockingIndicators <= 0 || status.BlockingFeedsTotal <= 0 || status.BlockingFeedsReady != status.BlockingFeedsTotal || len(status.EnforcementGeneration) != 64 {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.threatEnforcement.ActiveGeneration != status.EnforcementGeneration ||
		e.threatEnforcement.ProtectionGeneration != status.ProtectionGeneration ||
		e.threatEnforcement.Indicators != status.BlockingIndicators ||
		(e.threatEnforcement.State != "VERIFIED" && e.threatEnforcement.State != "VERIFIED_CLEANUP_PENDING")
}

func (e *Engine) threatFeedsIncomplete(status threatintel.Status) bool {
	return status.State == "FAILED" || status.Indicators <= 0 || status.BlockingFeedsTotal <= 0 || status.BlockingFeedsReady < status.BlockingFeedsTotal
}

func (e *Engine) intelligenceLoop(stop <-chan struct{}) {
	var enforcementRetryUTC time.Time
	var enforcementAttempts int
	var feedRetryUTC time.Time
	var feedFastAttempts int
	nextNativeVerifyUTC := time.Now().UTC().Add(threatWFPVerifyInterval)
	for {
		status := e.feeds.Status()
		now := time.Now().UTC()
		feedDue := status.NextSyncUTC.IsZero() || !now.Before(status.NextSyncUTC)
		if !feedDue && !feedRetryUTC.IsZero() && !now.Before(feedRetryUTC) && e.threatFeedsIncomplete(status) {
			feedDue = true
		}
		enforcementDue := e.threatEnforcementNeedsReconcile(status) && (enforcementRetryUTC.IsZero() || !now.Before(enforcementRetryUTC))
		if feedDue || enforcementDue {
			ctx, cancel := context.WithTimeout(context.Background(), 7*time.Minute)
			var err error
			if feedDue {
				err = e.SyncFeeds(ctx)
			} else {
				err = e.applyThreatEnforcement(ctx, status)
			}
			cancel()
			updated := e.feeds.Status()
			finishedAt := time.Now().UTC()
			if feedDue {
				if (err != nil || e.threatFeedsIncomplete(updated)) && feedFastAttempts < maxFastFeedRetries {
					feedRetryUTC = finishedAt.Add(feedStartupRetrySteps[feedFastAttempts])
					feedFastAttempts++
				} else if !e.threatFeedsIncomplete(updated) {
					feedRetryUTC = time.Time{}
					feedFastAttempts = 0
				} else {
					feedRetryUTC = time.Time{}
				}
			}
			if err != nil && e.threatEnforcementNeedsReconcile(updated) {
				enforcementAttempts++
				enforcementRetryUTC = finishedAt.Add(enforcementRetryBackoff(enforcementAttempts))
			} else {
				enforcementAttempts = 0
				enforcementRetryUTC = time.Time{}
				nextNativeVerifyUTC = finishedAt.Add(threatWFPVerifyInterval)
			}
			if err == nil {
				// A freshly verified Threat-IP/WFP generation is exactly the
				// trigger for promoting a persisted Kinetic arming intent.
				e.reconcileKinetic(finishedAt)
			}
			continue
		}

		// Periodic lightweight native WFP read-back: detects out-of-band rule
		// removal/drift within 2 minutes without spawning PowerShell.
		if !now.Before(nextNativeVerifyUTC) {
			if e.threatEnforcementConverged(status) && enforcementSnapshotPresent(e.feeds.SnapshotPath()) {
				verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 15*time.Second)
				rules, clean := verifyNativeThreatIntelFirewallFunc(verifyCtx, status.EnforcementGeneration)
				verifyCancel()
				if !clean || rules <= 0 {
					e.setThreatEnforcementFailure(status.EnforcementGeneration, "native WFP rule verification detected drift; self-healing queued")
					enforcementRetryUTC = time.Time{}
					continue
				}
			}
			nextNativeVerifyUTC = now.Add(threatWFPVerifyInterval)
		}

		nextWake := status.NextSyncUTC
		if e.threatFeedsIncomplete(status) && !feedRetryUTC.IsZero() && (nextWake.IsZero() || feedRetryUTC.Before(nextWake)) {
			nextWake = feedRetryUTC
		}
		if e.threatEnforcementNeedsReconcile(status) && !enforcementRetryUTC.IsZero() && (nextWake.IsZero() || enforcementRetryUTC.Before(nextWake)) {
			nextWake = enforcementRetryUTC
		}
		if !nextNativeVerifyUTC.IsZero() && (nextWake.IsZero() || nextNativeVerifyUTC.Before(nextWake)) {
			nextWake = nextNativeVerifyUTC
		}
		delay := time.Until(nextWake)
		if delay < 0 {
			delay = 0
		}
		timer := time.NewTimer(delay)
		select {
		case <-stop:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-e.intelligenceWake:
			// Policy verification, mode change, or polling update requested
			// immediate convergence; drop backoff wait and re-evaluate now.
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			enforcementRetryUTC = time.Time{}
			feedRetryUTC = time.Time{}
			continue
		case <-timer.C:
		}
	}
}

// wakeIntelligence asks the feed scheduler to recompute its next wake time.
func (e *Engine) wakeIntelligence() {
	if e == nil || e.intelligenceWake == nil {
		return
	}
	select {
	case e.intelligenceWake <- struct{}{}:
	default:
	}
}

// ThreatIntelPolling returns the effective validated polling policy together
// with the last/next synchronization timestamps.
func (e *Engine) ThreatIntelPolling() threatintel.PollingConfig {
	if e == nil || e.feeds == nil {
		return threatintel.PollingConfig{}
	}
	return e.feeds.PollingConfig()
}

// SetThreatIntelPolling validates and persists the automatic synchronization
// interval and wakes the scheduler so a shortened interval takes effect
// immediately. Feed authority and security gates are untouched.
func (e *Engine) SetThreatIntelPolling(ctx context.Context, seconds int) (threatintel.PollingConfig, error) {
	if e == nil || e.feeds == nil {
		return threatintel.PollingConfig{}, errors.New("threat intelligence manager unavailable")
	}
	if ctx == nil || ctx.Err() != nil {
		return e.feeds.PollingConfig(), errors.New("threat intelligence polling update requires an active request")
	}
	previous := e.feeds.PollingConfig()
	config, err := e.feeds.SetPollingIntervalSeconds(seconds)
	if err != nil {
		e.ledgerAppend("mhx.intelligence", "polling-interval", "rejected")
		return previous, err
	}
	if e.ledger != nil {
		if ledgerErr := e.ledger.Append("mhx.intelligence", "polling-interval", fmt.Sprintf("%ds", config.IntervalSeconds)); ledgerErr != nil {
			if _, rollbackErr := e.feeds.SetPollingIntervalSeconds(previous.IntervalSeconds); rollbackErr != nil {
				return config, fmt.Errorf("threat intelligence polling evidence failed and rollback failed: %w", ledgerErr)
			}
			return previous, fmt.Errorf("threat intelligence polling evidence failed: %w", ledgerErr)
		}
	}
	e.wakeIntelligence()
	return config, nil
}

func (e *Engine) ProtectedNetworkPolicy() ProtectedNetworkPolicy {
	return e.feeds.ProtectedNetworkPolicy()
}

func (e *Engine) SetProtectedNetworkPolicy(ctx context.Context, prefixes []string) (ProtectedNetworkPolicy, error) {
	if ctx == nil {
		return ProtectedNetworkPolicy{}, errors.New("protected network policy requires context")
	}
	e.threatEnforceMu.Lock()
	defer e.threatEnforceMu.Unlock()
	policy, err := e.feeds.SetProtectedPrefixes(prefixes)
	if err != nil {
		_ = e.ledger.Append("mhx.intelligence", "protected-networks", "rejected")
		return policy, err
	}
	status := e.feeds.Status()
	if status.BlockingIndicators > 0 && status.BlockingFeedsReady == status.BlockingFeedsTotal {
		if err := e.applyThreatEnforcementLocked(ctx, status); err != nil {
			_ = e.ledger.Append("mhx.intelligence", "protected-networks", "enforcement-pending")
			return policy, err
		}
	}
	_ = e.ledger.Append("mhx.intelligence", "protected-networks", "verified")
	return policy, nil
}
