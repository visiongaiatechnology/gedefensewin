// STATUS: DIAMANT VGT SUPREME
package mhx

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type snapshotConsistencyProtection struct {
	*fakeFeedPolicyProtection
	delay       time.Duration
	inFlight    atomic.Int32
	maxInFlight atomic.Int32
	mismatches  atomic.Int32
	calls       atomic.Int32
}

func (p *snapshotConsistencyProtection) ApplyThreatIntelligence(ctx context.Context, snapshotPath, generation string, indicators int) (FirewallResult, error) {
	cur := p.inFlight.Add(1)
	for {
		prev := p.maxInFlight.Load()
		if cur <= prev || p.maxInFlight.CompareAndSwap(prev, cur) {
			break
		}
	}
	defer p.inFlight.Add(-1)

	if p.delay > 0 {
		time.Sleep(p.delay)
	}
	raw, err := os.ReadFile(snapshotPath)
	if err != nil {
		p.mismatches.Add(1)
		return FirewallResult{}, err
	}
	var snap struct {
		GenerationSHA256           string   `json:"generationSha256"`
		ProtectionGenerationSHA256 string   `json:"protectionGenerationSha256"`
		ProtectedPrefixCount       int      `json:"protectedPrefixCount"`
		BlockIndicators            []string `json:"blockIndicators"`
	}
	if err := json.Unmarshal(raw, &snap); err != nil {
		p.mismatches.Add(1)
		return FirewallResult{}, err
	}
	if snap.GenerationSHA256 != generation || len(snap.BlockIndicators) != indicators {
		p.mismatches.Add(1)
		return FirewallResult{}, fmt.Errorf("snapshot mismatch: gen=%s/%s count=%d/%d", snap.GenerationSHA256, generation, len(snap.BlockIndicators), indicators)
	}
	p.calls.Add(1)
	res, err := p.fakeFeedPolicyProtection.ApplyThreatIntelligence(ctx, snapshotPath, generation, indicators)
	if err != nil {
		return FirewallResult{}, err
	}
	res.ProtectionGeneration = snap.ProtectionGenerationSHA256
	res.ProtectedPrefixCount = snap.ProtectedPrefixCount
	return res, nil
}

func TestApplyThreatEnforcementSerializesSnapshotConsistency(t *testing.T) {
	engine, base, _ := newFeedPolicyEngine(t, false)
	chk := &snapshotConsistencyProtection{
		fakeFeedPolicyProtection: base,
		delay:                    15 * time.Millisecond,
	}
	engine.protection = chk

	ctx := context.Background()
	staleStatus := engine.feeds.Status()

	var wg sync.WaitGroup
	errs := make(chan error, 6)
	wg.Add(3)
	go func() {
		defer wg.Done()
		_, err := engine.SetProtectedNetworkPolicy(ctx, []string{"1.1.1.1/32"})
		errs <- err
	}()
	go func() {
		defer wg.Done()
		errs <- engine.applyThreatEnforcement(ctx, staleStatus)
	}()
	go func() {
		defer wg.Done()
		_, err := engine.SetProtectedNetworkPolicy(ctx, []string{"8.8.8.8/32"})
		errs <- err
	}()
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent enforcement failed: %v", err)
		}
	}
	if chk.maxInFlight.Load() != 1 {
		t.Fatalf("concurrent ApplyThreatIntelligence calls were not serialized: maxInFlight=%d", chk.maxInFlight.Load())
	}
	if chk.mismatches.Load() != 0 {
		t.Fatalf("snapshot consistency mismatch observed: %d", chk.mismatches.Load())
	}
	finalStatus := engine.feeds.Status()
	engine.mu.RLock()
	te := engine.threatEnforcement
	engine.mu.RUnlock()
	if te.State != "VERIFIED" || te.ActiveGeneration != finalStatus.EnforcementGeneration || te.ProtectionGeneration != finalStatus.ProtectionGeneration {
		t.Fatalf("final threat enforcement state did not converge: te=%+v status=%+v", te, finalStatus)
	}
}

func TestThreatEnforcementConvergedTracksProtectionGeneration(t *testing.T) {
	engine, _, _ := newFeedPolicyEngine(t, false)
	ctx := context.Background()
	status := engine.feeds.Status()
	if err := engine.applyThreatEnforcement(ctx, status); err != nil {
		t.Fatalf("initial enforcement failed: %v", err)
	}
	if !engine.threatEnforcementConverged(engine.feeds.Status()) {
		t.Fatal("expected enforcement to be marked converged immediately after verification")
	}
	if _, err := engine.feeds.SetProtectedPrefixes([]string{"1.1.1.1/32"}); err != nil {
		t.Fatalf("SetProtectedPrefixes failed: %v", err)
	}
	if engine.threatEnforcementConverged(engine.feeds.Status()) {
		t.Fatal("expected ProtectionGeneration change to invalidate converged state")
	}
}
