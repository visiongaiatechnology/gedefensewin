// STATUS: DIAMANT VGT SUPREME
//go:build windows

package mhx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

// captureFirewallReconciler is a deterministic native-firewall double: it
// records the Soll state the MHX engine hands to the diff layer.
type captureFirewallReconciler struct {
	syncCalls   int
	lastDesired []winapi.FirewallProgramRule
	lastGroup   string
	profiles    []winapi.FirewallProfileSnapshot
	result      winapi.FirewallSyncResult
	rules       []winapi.FirewallRuleState
	err         error
}

func (f *captureFirewallReconciler) ProgramRules(context.Context, string) ([]winapi.FirewallRuleState, error) {
	return f.rules, nil
}

func (f *captureFirewallReconciler) SyncProgramAllowRules(_ context.Context, group string, desired []winapi.FirewallProgramRule) (winapi.FirewallSyncResult, error) {
	f.syncCalls++
	f.lastGroup = group
	f.lastDesired = append([]winapi.FirewallProgramRule(nil), desired...)
	return f.result, f.err
}

func (f *captureFirewallReconciler) Profiles(context.Context) ([]winapi.FirewallProfileSnapshot, error) {
	return f.profiles, nil
}

// mustNotBeCalledProtection fails the test when the signed PowerShell
// transaction is invoked on a path that must stay native.
type mustNotBeCalledProtection struct {
	calls []string
}

func (p *mustNotBeCalledProtection) record(name string) {
	p.calls = append(p.calls, name)
}

func (p *mustNotBeCalledProtection) ApplyThreatIntelligence(context.Context, string, string, int) (FirewallResult, error) {
	p.record("ti")
	return FirewallResult{}, errors.New("signed transaction must not run")
}

func (p *mustNotBeCalledProtection) Applications(context.Context, string, string) (ApplicationAllowResult, error) {
	p.record("applications")
	return ApplicationAllowResult{}, errors.New("signed transaction must not run")
}

func (p *mustNotBeCalledProtection) ApplyAppControl(context.Context, string) (AppControlResult, error) {
	p.record("appcontrol")
	return AppControlResult{}, errors.New("signed transaction must not run")
}

func (p *mustNotBeCalledProtection) Apply(context.Context, string) (ProtectionResult, error) {
	p.record("apply")
	return ProtectionResult{}, errors.New("signed transaction must not run")
}

func testSignedSystemBinaryEntry(t *testing.T) ApplicationAllow {
	t.Helper()
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		t.Skip("SystemRoot unavailable")
	}
	path := filepath.Join(systemRoot, "System32", "notepad.exe")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("signed system binary unavailable: %v", err)
	}
	return applicationAllowTestEntry(path, sha256OfTestFile(t, path))
}

func TestApplicationAllowSyncUsesNativeReconcilerOnly(t *testing.T) {
	valid := testSignedSystemBinaryEntry(t)
	invalid := applicationAllowTestEntry(valid.Path, "0000000000000000000000000000000000000000000000000000000000000000")
	engine := &Engine{root: t.TempDir(), protection: &mustNotBeCalledProtection{}}
	store := newApplicationAllowStore(engine.root)
	if err := store.write(context.Background(), []ApplicationAllow{valid, invalid}); err != nil {
		t.Fatalf("seed store: %v", err)
	}

	reconciler := &captureFirewallReconciler{result: winapi.FirewallSyncResult{Group: applicationAllowGroupName, Desired: 1, Rules: 1, Unchanged: 1, Mutated: false}}
	previous := mhxFirewallOverride
	mhxFirewallOverride = reconciler
	defer func() { mhxFirewallOverride = previous }()

	result, err := engine.syncApplicationAllowPolicy(context.Background())
	if err != nil {
		t.Fatalf("native allow sync failed: %v", err)
	}
	if result.Count != 1 || len(result.Entries) != 1 {
		t.Fatalf("verified count = %d entries=%+v", result.Count, result.Entries)
	}
	if reconciler.syncCalls != 1 || reconciler.lastGroup != applicationAllowGroupName {
		t.Fatalf("native reconciler calls = %d group=%q", reconciler.syncCalls, reconciler.lastGroup)
	}
	if len(reconciler.lastDesired) != 1 || reconciler.lastDesired[0].Program != valid.Path {
		t.Fatalf("desired rules = %+v", reconciler.lastDesired)
	}
	if !strings.HasPrefix(reconciler.lastDesired[0].Name, applicationAllowRulePrefix) {
		t.Fatalf("desired rule name %q has no deterministic prefix", reconciler.lastDesired[0].Name)
	}
	entries, repaired, _, err := store.read(context.Background())
	if err != nil {
		t.Fatalf("store read after repair: %v", err)
	}
	if repaired {
		t.Fatal("sync did not repair the persisted allow database")
	}
	if len(entries) != 1 || entries[0].SHA256 != valid.SHA256 {
		t.Fatalf("store not repaired to verified entries: %+v", entries)
	}
	protection := engine.protection.(*mustNotBeCalledProtection)
	if len(protection.calls) != 0 {
		t.Fatalf("signed PowerShell transaction was called on the native path: %v", protection.calls)
	}
}

func TestReconcilePolicySkipsSignedTransactionWhenNativeStateVerifies(t *testing.T) {
	controller := &fakeProtectionController{}
	engine := testModeEngine(t, controller, "guarded")
	previous := mhxNativeStateVerifier
	mhxNativeStateVerifier = func(context.Context, string) error { return nil }
	defer func() { mhxNativeStateVerifier = previous }()

	if err := engine.ReconcilePolicy(context.Background()); err != nil {
		t.Fatalf("native reconciliation failed: %v", err)
	}
	if len(controller.calls) != 0 {
		t.Fatalf("signed transaction ran although native state verified: %v", controller.calls)
	}
	engine.mu.RLock()
	health := engine.protectionHealth
	engine.mu.RUnlock()
	if health != "VERIFIED" {
		t.Fatalf("protection health = %q", health)
	}
}

func TestReconcilePolicyFallsBackToSignedTransactionOnDrift(t *testing.T) {
	controller := &fakeProtectionController{}
	engine := testModeEngine(t, controller, "guarded")
	previous := mhxNativeStateVerifier
	mhxNativeStateVerifier = func(context.Context, string) error { return errors.New("drift") }
	defer func() { mhxNativeStateVerifier = previous }()

	started := time.Now()
	if err := engine.ReconcilePolicy(context.Background()); err != nil {
		t.Fatalf("drift reconciliation failed: %v", err)
	}
	if len(controller.calls) == 0 {
		t.Fatal("drift did not trigger the signed correction transaction")
	}
	engine.mu.RLock()
	health := engine.protectionHealth
	engine.mu.RUnlock()
	if health != "VERIFIED" {
		t.Fatalf("protection health = %q", health)
	}
	if elapsed := time.Since(started); elapsed > 30*time.Second {
		t.Fatalf("reconciliation took too long: %s", elapsed)
	}
}
