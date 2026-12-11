// STATUS: PLATIN VGT SUPREME
package app

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/windows/internal/spyware"
	"github.com/visiongaiatechnology/gedefense/windows/internal/witness"
)

func TestV6RuntimeWitnessEnableRequiresProvisioning(t *testing.T) {
	root := t.TempDir()
	ledger, err := evidence.Open(filepath.Join(root, "evidence.jsonl"), filepath.Join(root, "evidence.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ledger.Close() })

	runtime := newV6Runtime(root, root, "5.3.0", ledger)
	t.Cleanup(func() { _ = runtime.Close() })

	// Default: witness disabled, spyware all sensors enabled.
	runtime.Restore(defaultV6Config())
	if report := runtime.WitnessStatus(); report.Status != witness.StatusDisabled {
		t.Fatalf("expected DISABLED by default, got %s", report.Status)
	}
	if !runtime.SpywareStatus().Enabled {
		t.Fatal("expected spyware enabled by default")
	}

	// Explicit operator activation without witness/settings.json fails closed.
	cfg := defaultV6Config()
	cfg.WitnessEnabled = true
	if err := runtime.Configure(context.Background(), cfg); err == nil {
		t.Fatal("expected missing witness/settings.json to reject explicit enable")
	}
	if report := runtime.WitnessStatus(); report.Status != witness.StatusFault {
		t.Fatalf("expected FAULT after unprovisioned enable attempt, got %s", report.Status)
	}
	if state, _ := runtime.WitnessSettingsState(); state != witnessStateMissing {
		t.Fatalf("expected MISSING witness settings state, got %q", state)
	}
}

func TestV6RuntimeSpywareActiveMode(t *testing.T) {
	root := t.TempDir()
	ledger, err := evidence.Open(filepath.Join(root, "evidence.jsonl"), filepath.Join(root, "evidence.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ledger.Close() })

	runtime := newV6Runtime(root, root, "6.2.0", ledger)
	t.Cleanup(func() { _ = runtime.Close() })

	if status := runtime.SpywareStatus(); status.Mode != v6SpywareModeObserve || status.ActiveEnforced || status.ActiveEnforceReady {
		t.Fatalf("expected default observe mode without enforcer, got %+v", status)
	}
	// Switching to active without a real enforcer wired stays honestly unenforced.
	if err := runtime.SetSpywareMode(context.Background(), "active"); err != nil {
		t.Fatalf("SetSpywareMode active: %v", err)
	}
	if status := runtime.SpywareStatus(); status.Mode != v6SpywareModeActive || status.ActiveEnforced || status.ActiveEnforceReady {
		t.Fatalf("expected ActiveEnforced=false when no enforcer is attached, got %+v", status)
	}

	// Attaching a real containment hook transitions ActiveEnforced to true and invokes it on CRITICAL findings.
	var invoked int
	runtime.SetSpywareEnforcer(func(f spyware.Finding) (string, bool) {
		invoked++
		return "ACTIVE_CONTAINED|TEST", true
	})
	if status := runtime.SpywareStatus(); !status.ActiveEnforceReady || !status.ActiveEnforced {
		t.Fatalf("expected ActiveEnforced=true with attached enforcer, got %+v", status)
	}
	recorded := runtime.spywareEngine().HandleLSASSAccess(spyware.ProcessVMRead, `C:\Temp\evil_dumper.exe`, "unsigned")
	if recorded == nil || recorded.Response != "ACTIVE_CONTAINED|TEST" || invoked != 1 {
		t.Fatalf("expected active enforcer execution, recorded=%+v invoked=%d", recorded, invoked)
	}
	if err := runtime.SetSpywareMode(context.Background(), "bogus"); err == nil {
		t.Fatal("expected invalid spywareMode rejection")
	}
}

func TestParseLSASSEventXMLEliminatesSelfFPAndRequiresObjectName(t *testing.T) {
	selfEvent := `<Event><System><EventID>4656</EventID><EventRecordID>101</EventRecordID></System><EventData>` +
		`<Data Name='ProcessName'>C:\Windows\System32\lsass.exe</Data>` +
		`<Data Name='ObjectName'>\REGISTRY\MACHINE\SYSTEM</Data>` +
		`<Data Name='AccessMask'>0x10</Data></EventData></Event>`
	if _, _, ok := parseLSASSEventXML(selfEvent); ok {
		t.Fatal("expected non-LSASS ObjectName from lsass.exe self-event to be rejected")
	}

	selfTargetEvent := `<Event><System><EventID>4656</EventID><EventRecordID>102</EventRecordID></System><EventData>` +
		`<Data Name='ProcessName'>C:\Windows\System32\lsass.exe</Data>` +
		`<Data Name='ObjectName'>\Device\HarddiskVolume3\Windows\System32\lsass.exe</Data>` +
		`<Data Name='AccessMask'>0x10</Data></EventData></Event>`
	if _, _, ok := parseLSASSEventXML(selfTargetEvent); ok {
		t.Fatal("expected lsass.exe self-handle event to be suppressed")
	}

	realDumpEvent := `<Event><System><EventID>4663</EventID><EventRecordID>103</EventRecordID></System><EventData>` +
		`<Data Name='ProcessName'>C:\Temp\dumper.exe</Data>` +
		`<Data Name='ObjectName'>\Device\HarddiskVolume3\Windows\System32\lsass.exe</Data>` +
		`<Data Name='AccessMask'>0x1410</Data></EventData></Event>`
	ev, key, ok := parseLSASSEventXML(realDumpEvent)
	if !ok {
		t.Fatal("expected real LSASS ObjectName access from non-lsass process to parse")
	}
	if ev.CallerImage != `C:\Temp\dumper.exe` || ev.AccessMask != 0x1410 || key == "" {
		t.Fatalf("unexpected parsed LSASS event: %+v key=%q", ev, key)
	}
}

func TestExtractSpywareTargetPathAndLockProbe(t *testing.T) {
	finding := spyware.Finding{
		Evidence: []string{"callerImage=C:\\Users\\alice\\dumper.exe", "accessMask=0x10"},
	}
	if got := extractSpywareTargetPath(finding); got != `C:\Users\alice\dumper.exe` {
		t.Fatalf("extractSpywareTargetPath = %q", got)
	}
	_, state := probeHostWorkstationLock()
	if state != v6LockLocked && state != v6LockUnlocked && state != v6LockUnavailable {
		t.Fatalf("unexpected lock state %q", state)
	}
	_ = time.Second
}
