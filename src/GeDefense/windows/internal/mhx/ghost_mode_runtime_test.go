// STATUS: DIAMANT VGT SUPREME
//go:build windows

package mhx

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/visiongaiatechnology/gedefense/windows/internal/mhx/telemetry"
)

func TestGhostModeRuntimeState(t *testing.T) {
	t.Cleanup(telemetry.OverrideFirewallApply(func(bool) error { return nil }))
	hostsPath := filepath.Join(t.TempDir(), "hosts")
	t.Cleanup(telemetry.OverrideHostsFile(hostsPath))
	if err := os.WriteFile(hostsPath, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := OpenSentinelStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if applied, lastError := store.GhostRuntime(); applied || lastError != "" {
		t.Fatalf("unexpected initial ghost runtime: applied=%v err=%q", applied, lastError)
	}
	if err := store.SetGhostMode(true, "runtime state test"); err != nil {
		t.Fatal(err)
	}
	if applied, lastError := store.GhostRuntime(); !applied || lastError != "" {
		t.Fatalf("ghost runtime must be applied after enable: applied=%v err=%q", applied, lastError)
	}
	if err := store.SetGhostMode(false, "runtime state test disabled"); err != nil {
		t.Fatal(err)
	}
	if applied, lastError := store.GhostRuntime(); applied || lastError != "" {
		t.Fatalf("ghost runtime must be clean after disable: applied=%v err=%q", applied, lastError)
	}
}
