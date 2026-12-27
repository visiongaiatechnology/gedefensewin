// STATUS: DIAMANT VGT SUPREME
package mhx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	platformatomic "github.com/visiongaiatechnology/gedefense/windows/internal/platform/atomic"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (e *Engine) Mode() string { e.mu.RLock(); defer e.mu.RUnlock(); return e.mode }

func (e *Engine) SetMode(parent context.Context, mode string) error {
	if mode != "monitor" && mode != "guarded" && mode != "sovereign" {
		return errors.New("unsupported MHX protection mode")
	}
	if parent == nil {
		return errors.New("MHX mode transition requires context")
	}

	ctx, cancel := context.WithTimeout(parent, 10*time.Minute)
	defer cancel()
	if err := e.acquirePolicy(ctx); err != nil {
		return fmt.Errorf("MHX policy gate unavailable: %w", err)
	}
	defer e.releasePolicy()

	if err := e.ledger.Verify(); err != nil {
		e.setProtectionHealth("DEGRADED")
		return fmt.Errorf("evidence ledger verification failed: %w", err)
	}
	previous := e.Mode()
	if mode == previous {
		return nil
	}

	if err := e.applyVerifiedMode(ctx, mode); err != nil {
		rollbackErr := e.rollbackMode(previous)
		if rollbackErr != nil {
			e.setProtectionHealth("DEGRADED")
			_ = e.ledger.Append("mhx.mode", "protection-mode", "transition-failed-rollback-failed")
			return fmt.Errorf("MHX mode transition failed: %w; rollback failed: %v", err, rollbackErr)
		}
		e.setProtectionHealth("VERIFIED")
		_ = e.ledger.Append("mhx.mode", "protection-mode", "transition-failed-rolled-back")
		return err
	}

	if err := e.persistMode(mode); err != nil {
		rollbackErr := e.rollbackMode(previous)
		if rollbackErr != nil {
			e.setProtectionHealth("DEGRADED")
			_ = e.ledger.Append("mhx.mode", "protection-mode", "persist-failed-rollback-failed")
			return fmt.Errorf("MHX mode persistence failed: %w; rollback failed: %v", err, rollbackErr)
		}
		e.setProtectionHealth("VERIFIED")
		_ = e.ledger.Append("mhx.mode", "protection-mode", "persist-failed-rolled-back")
		return err
	}

	if err := e.ledger.Append("mhx.mode", "protection-mode", mode); err != nil {
		rollbackErr := e.rollbackMode(previous)
		if rollbackErr != nil {
			e.setProtectionHealth("DEGRADED")
			return fmt.Errorf("evidence commit failed: %w; rollback failed: %v", err, rollbackErr)
		}
		e.setProtectionHealth("VERIFIED")
		return fmt.Errorf("evidence commit failed; protection rolled back: %w", err)
	}

	e.mu.Lock()
	e.mode = mode
	e.mu.Unlock()
	e.setProtectionHealth("VERIFIED")
	return nil
}

func (e *Engine) persistMode(mode string) error {
	payload, err := json.Marshal(struct {
		Mode       string    `json:"mode"`
		UpdatedUTC time.Time `json:"updatedUtc"`
	}{mode, time.Now().UTC()})
	if err != nil {
		return err
	}
	return platformatomic.WriteFile(filepath.Join(e.root, "mode.json"), ".mhx-state-*.tmp", append(payload, '\n'))
}

func (e *Engine) rollbackMode(previous string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	var rollbackErrors []error
	if err := e.applyVerifiedMode(ctx, previous); err != nil {
		rollbackErrors = append(rollbackErrors, fmt.Errorf("protection rollback: %w", err))
	}
	if err := e.persistMode(previous); err != nil {
		rollbackErrors = append(rollbackErrors, fmt.Errorf("mode-state rollback: %w", err))
	}
	return errors.Join(rollbackErrors...)
}

func (e *Engine) applyVerifiedMode(ctx context.Context, mode string) error {
	if mode == "sovereign" {
		appControl, err := e.protection.ApplyAppControl(ctx, "Enforce")
		if err != nil {
			return err
		}
		if !appControl.Enforced || !appControl.KernelEnforcement {
			return errors.New("app control kernel enforcement verification failed")
		}
		e.kernelEnforcement.Store(appControl.KernelEnforcement)
	}

	verified, err := e.protection.Apply(ctx, mode)
	if err != nil {
		return err
	}
	if verified.Mode != mode || !verified.DefenderRealtime || !verified.ProcessTelemetry || (mode == "sovereign" && !verified.NetworkDefaultDeny) {
		return errors.New("MHX protection verification failed")
	}

	if mode != "sovereign" {
		appControl, err := e.protection.ApplyAppControl(ctx, "Audit")
		if err != nil {
			return err
		}
		if appControl.Enforced || appControl.KernelEnforcement {
			return errors.New("app control audit verification failed")
		}
		e.kernelEnforcement.Store(false)
	}
	// The signed transaction verified every applied OS effect end-to-end; the
	// receipt allows the periodic reconciliation to prove the same state natively
	// instead of re-running the PowerShell transaction every ten minutes.
	e.recordProtectionVerification(mode)
	return nil
}

func (e *Engine) acquirePolicy(ctx context.Context) error {
	if ctx == nil {
		return errors.New("policy operation requires context")
	}
	e.policyOnce.Do(func() { e.policyGate = make(chan struct{}, 1) })
	select {
	case e.policyGate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *Engine) releasePolicy() {
	<-e.policyGate
}

func (e *Engine) setProtectionHealth(state string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.protectionHealth = state
	if state == "VERIFIED" {
		e.protectionVerifiedUTC = time.Now().UTC()
		return
	}
	e.protectionVerifiedUTC = time.Time{}
}

func (e *Engine) loadMode() error {
	payload, err := os.ReadFile(filepath.Join(e.root, "mode.json"))
	if err != nil {
		return err
	}
	var state struct {
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal(payload, &state); err != nil {
		return err
	}
	if state.Mode != "monitor" && state.Mode != "guarded" && state.Mode != "sovereign" {
		return errors.New("persisted MHX mode is invalid")
	}
	e.mode = state.Mode
	return nil
}

func (e *Engine) Applications(ctx context.Context) ([]ApplicationAllow, error) {
	if err := e.acquirePolicy(ctx); err != nil {
		return nil, err
	}
	defer e.releasePolicy()
	return e.listApplicationAllowPolicy(ctx)
}

func (e *Engine) SetApplication(ctx context.Context, action, path string) ([]ApplicationAllow, error) {
	if action != "Add" && action != "Remove" {
		return nil, errors.New("application allow action rejected")
	}
	if err := e.acquirePolicy(ctx); err != nil {
		return nil, err
	}
	defer e.releasePolicy()
	result, err := e.protection.Applications(ctx, action, path)
	if err != nil {
		_ = e.ledger.Append("mhx.sovereign", "application-allow", "failed")
		return nil, err
	}
	appAction := "Audit"
	if e.Mode() == "sovereign" {
		appAction = "Enforce"
	}
	appControl, appErr := e.protection.ApplyAppControl(ctx, appAction)
	if appErr != nil {
		e.setProtectionHealth("DEGRADED")
		_ = e.ledger.Append("mhx.sovereign", "appcontrol-refresh", "failed")
		return nil, appErr
	}
	if appAction == "Enforce" && (!appControl.Enforced || !appControl.KernelEnforcement) {
		e.setProtectionHealth("DEGRADED")
		_ = e.ledger.Append("mhx.sovereign", "appcontrol-refresh", "verification-failed")
		return nil, errors.New("app control kernel enforcement verification failed")
	}
	if appAction == "Audit" && (appControl.Enforced || appControl.KernelEnforcement) {
		e.setProtectionHealth("DEGRADED")
		_ = e.ledger.Append("mhx.sovereign", "appcontrol-refresh", "verification-failed")
		return nil, errors.New("app control audit verification failed")
	}
	e.kernelEnforcement.Store(appControl.KernelEnforcement)
	_ = e.ledger.Append("mhx.sovereign", "application-allow", strings.ToLower(action))
	return result.Entries, nil
}

func (e *Engine) allowVerificationLoop(stop <-chan struct{}) {
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-stop:
			return
		case <-timer.C:
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			if err := e.acquirePolicy(ctx); err == nil {
				_, verifyErr := e.syncApplicationAllowPolicy(ctx)
				e.releasePolicy()
				if verifyErr != nil {
					if e.Mode() == "sovereign" {
						e.setProtectionHealth("DEGRADED")
					}
					_ = e.ledger.Append("mhx.sovereign", "application-integrity", "failed")
				}
			} else if e.Mode() == "sovereign" {
				e.setProtectionHealth("DEGRADED")
				_ = e.ledger.Append("mhx.sovereign", "application-integrity", "policy-gate-unavailable")
			}
			cancel()
			timer.Reset(time.Minute)
		}
	}
}

func (e *Engine) ReconcilePolicy(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, 3*time.Minute)
	defer cancel()
	if err := e.acquirePolicy(ctx); err != nil {
		e.setProtectionHealth("DEGRADED")
		_ = e.ledger.Append("mhx.enforcement", "policy-gate", "degraded")
		return fmt.Errorf("MHX policy gate unavailable: %w", err)
	}
	defer e.releasePolicy()

	if err := e.ledger.Verify(); err != nil {
		e.setProtectionHealth("DEGRADED")
		_ = e.ledger.Append("mhx.enforcement", "evidence-ledger", "degraded")
		return fmt.Errorf("evidence ledger verification failed: %w", err)
	}

	// A concurrent startup reconciliation may already have verified this mode.
	// Coalesce queued UI retries under the same policy gate.
	e.mu.RLock()
	recentlyVerified := e.protectionHealth == "VERIFIED" && time.Since(e.protectionVerifiedUTC) < 30*time.Second
	e.mu.RUnlock()
	if recentlyVerified {
		return nil
	}

	// Native read-back first: when the signed transaction's receipt is valid for
	// the current mode and every observable OS effect still matches, no
	// PowerShell transaction is spawned. Any drift falls through to the signed
	// correction transaction below.
	if nativeErr := e.verifyNativeStateForReconcile(ctx, e.Mode()); nativeErr == nil {
		e.setProtectionHealth("VERIFIED")
		if e.feeds != nil && e.threatEnforcementNeedsReconcile(e.feeds.Status()) {
			e.wakeIntelligence()
		}
		if err := e.ledger.Append("mhx.enforcement", "policy-reconciliation", "native-verified"); err != nil {
			e.setProtectionHealth("DEGRADED")
			return fmt.Errorf("native policy reconciliation evidence commit: %w", err)
		}
		return nil
	}

	err := e.applyVerifiedMode(ctx, e.Mode())
	if err != nil {
		e.setProtectionHealth("DEGRADED")
		reason := strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return ' '
			}
			return r
		}, strings.TrimSpace(err.Error()))
		if len(reason) > 180 {
			reason = reason[:180]
		}
		_ = e.ledger.Append("mhx.enforcement", "policy-reconciliation", "degraded: "+reason)
		return fmt.Errorf("MHX policy reconciliation failed: %w", err)
	}
	if err := e.ledger.Append("mhx.enforcement", "policy-reconciliation", "verified"); err != nil {
		e.setProtectionHealth("DEGRADED")
		return fmt.Errorf("policy reconciliation evidence commit: %w", err)
	}
	e.setProtectionHealth("VERIFIED")
	if e.feeds != nil && e.threatEnforcementNeedsReconcile(e.feeds.Status()) {
		e.wakeIntelligence()
	}
	return nil
}

var policyRetrySteps = []time.Duration{
	10 * time.Second,
	25 * time.Second,
	time.Minute,
	2 * time.Minute,
	5 * time.Minute,
	10 * time.Minute,
}

func policyRetryBackoff(attempt int) time.Duration {
	if attempt <= 1 {
		return policyRetrySteps[0]
	}
	idx := attempt - 1
	if idx >= len(policyRetrySteps) {
		return policyRetrySteps[len(policyRetrySteps)-1]
	}
	return policyRetrySteps[idx]
}

// wakePolicy requests an immediate protection-policy reconciliation pass.
func (e *Engine) wakePolicy() {
	if e == nil || e.policyWake == nil {
		return
	}
	select {
	case e.policyWake <- struct{}{}:
	default:
	}
}

func (e *Engine) policyReconciliationLoop(stop <-chan struct{}) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	failAttempts := 0
	for {
		select {
		case <-stop:
			return
		case <-e.policyWake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			failAttempts = 0
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			err := e.ReconcilePolicy(ctx)
			cancel()
			if err != nil {
				failAttempts++
				timer.Reset(policyRetryBackoff(failAttempts))
			} else {
				failAttempts = 0
				timer.Reset(10 * time.Minute)
			}
		case <-timer.C:
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			err := e.ReconcilePolicy(ctx)
			cancel()
			if err != nil {
				failAttempts++
				timer.Reset(policyRetryBackoff(failAttempts))
			} else {
				failAttempts = 0
				timer.Reset(10 * time.Minute)
			}
		}
	}
}
