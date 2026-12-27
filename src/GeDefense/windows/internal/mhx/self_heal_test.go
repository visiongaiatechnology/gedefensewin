// STATUS: DIAMANT VGT SUPREME
package mhx

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestColdStartAdoptsCleanNativeWFPRulesWithoutPowerShell(t *testing.T) {
	engine, fake, _ := newFeedPolicyEngine(t, false)
	origVerify := verifyNativeThreatIntelFirewallFunc
	t.Cleanup(func() { verifyNativeThreatIntelFirewallFunc = origVerify })

	var verifyCalls int
	verifyNativeThreatIntelFirewallFunc = func(_ context.Context, generation string) (int, bool) {
		verifyCalls++
		return 6, len(generation) == 64
	}

	engine.mu.Lock()
	engine.threatEnforcement = ThreatEnforcementStatus{State: "UNVERIFIED"}
	engine.mu.Unlock()

	status := engine.feeds.Status()
	if err := engine.applyThreatEnforcement(context.Background(), status); err != nil {
		t.Fatalf("cold-start native adoption failed: %v", err)
	}
	if verifyCalls != 1 {
		t.Fatalf("expected 1 native firewall verification call, got %d", verifyCalls)
	}
	if fake.calls != 0 {
		t.Fatalf("expected zero PowerShell ApplyThreatIntelligence calls on clean cold start, got %d", fake.calls)
	}
	engine.mu.RLock()
	te := engine.threatEnforcement
	engine.mu.RUnlock()
	if te.State != "VERIFIED" || te.Mode != "native-verified" || te.Rules != 6 || te.Shards != 3 {
		t.Fatalf("unexpected adopted enforcement state: %+v", te)
	}
	if te.ActiveGeneration != status.EnforcementGeneration || te.ProtectionGeneration != status.ProtectionGeneration || te.Indicators != status.BlockingIndicators {
		t.Fatalf("adopted generation metadata mismatch: te=%+v status=%+v", te, status)
	}
}

func TestColdStartDoesNotAdoptWhenEnforcementSnapshotMissing(t *testing.T) {
	engine, fake, _ := newFeedPolicyEngine(t, false)
	origVerify := verifyNativeThreatIntelFirewallFunc
	t.Cleanup(func() { verifyNativeThreatIntelFirewallFunc = origVerify })

	verifyNativeThreatIntelFirewallFunc = func(_ context.Context, _ string) (int, bool) {
		return 6, true
	}
	if err := os.Remove(engine.feeds.SnapshotPath()); err != nil {
		t.Fatalf("remove snapshot: %v", err)
	}
	engine.mu.Lock()
	engine.threatEnforcement = ThreatEnforcementStatus{State: "UNVERIFIED"}
	engine.mu.Unlock()

	if err := engine.applyThreatEnforcement(context.Background(), engine.feeds.Status()); err != nil {
		t.Fatalf("expected fallback apply path to succeed, got %v", err)
	}
	if fake.calls != 1 {
		t.Fatalf("expected fallback PowerShell apply when snapshot file missing, got %d calls", fake.calls)
	}
}

func TestThreatEnforcementNeedsReconcileDetectsMetadataDrift(t *testing.T) {
	engine, _, _ := newFeedPolicyEngine(t, false)
	status := engine.feeds.Status()
	engine.mu.Lock()
	engine.threatEnforcement = ThreatEnforcementStatus{
		State:                "VERIFIED",
		ActiveGeneration:     status.EnforcementGeneration,
		ProtectionGeneration: status.ProtectionGeneration,
		Indicators:           status.BlockingIndicators,
	}
	engine.mu.Unlock()
	if engine.threatEnforcementNeedsReconcile(status) {
		t.Fatal("expected converged state not to need reconcile")
	}
	engine.mu.Lock()
	engine.threatEnforcement.ProtectionGeneration = "different"
	engine.mu.Unlock()
	if !engine.threatEnforcementNeedsReconcile(status) {
		t.Fatal("expected ProtectionGeneration drift to trigger reconcile")
	}
	engine.mu.Lock()
	engine.threatEnforcement.ProtectionGeneration = status.ProtectionGeneration
	engine.threatEnforcement.Indicators = status.BlockingIndicators - 1
	engine.mu.Unlock()
	if !engine.threatEnforcementNeedsReconcile(status) {
		t.Fatal("expected Indicators count drift to trigger reconcile")
	}
}

func TestSelfHealingBackoffsAreFastAndBounded(t *testing.T) {
	if got := enforcementRetryBackoff(1); got != 5*time.Second {
		t.Fatalf("enforcement attempt 1 = %v, want 5s", got)
	}
	if got := enforcementRetryBackoff(99); got != 5*time.Minute {
		t.Fatalf("enforcement cap = %v, want 5m", got)
	}
	if got := policyRetryBackoff(1); got != 10*time.Second {
		t.Fatalf("policy attempt 1 = %v, want 10s", got)
	}
	if got := policyRetryBackoff(99); got != 10*time.Minute {
		t.Fatalf("policy cap = %v, want 10m", got)
	}
	if got := styxWFPRetryBackoff(1); got != 5*time.Second {
		t.Fatalf("styx attempt 1 = %v, want 5s", got)
	}
	if got := styxWFPRetryBackoff(99); got != 2*time.Minute {
		t.Fatalf("styx cap = %v, want 2m", got)
	}
}

func TestWakeHelpersAreNilSafeAndNonBlocking(t *testing.T) {
	var nilEngine *Engine
	nilEngine.wakePolicy()
	nilEngine.wakeIntelligence()
	e := &Engine{
		policyWake:       make(chan struct{}, 1),
		intelligenceWake: make(chan struct{}, 1),
	}
	e.wakePolicy()
	e.wakePolicy()
	e.wakeIntelligence()
	e.wakeIntelligence()
	if len(e.policyWake) != 1 || len(e.intelligenceWake) != 1 {
		t.Fatalf("expected coalesced wake signals, got policy=%d intel=%d", len(e.policyWake), len(e.intelligenceWake))
	}
}

func TestStyxWFPNeedsReconcile(t *testing.T) {
	engine := newWiredStyxEngine(t)
	enforcer := &fakeStyxEnforcer{}
	engine.styxEnforceMu.Lock()
	engine.styxWFP = enforcer
	engine.styxEnforceMu.Unlock()

	engine.mu.Lock()
	engine.styxDesiredMode = StyxModeObserve
	engine.mu.Unlock()
	if engine.styxWFPNeedsReconcile() {
		t.Fatal("observe mode should not require WFP reconcile")
	}

	engine.mu.Lock()
	engine.styxDesiredMode = StyxModeEnforce
	engine.mu.Unlock()
	if !engine.styxWFPNeedsReconcile() {
		t.Fatal("enforce mode with inactive WFP should require reconcile")
	}

	enforcer.state.Active = true
	if engine.styxWFPNeedsReconcile() {
		t.Fatal("enforce mode with active WFP should not require reconcile")
	}
}
