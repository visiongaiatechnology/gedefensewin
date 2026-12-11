// STATUS: DIAMANT VGT SUPREME
//go:build windows

package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/visiongaiatechnology/gedefense/windows/internal/lockdown"
)

func TestV6RuntimeInitializesAndClosesIsolationSubsystems(t *testing.T) {
	dataRoot := t.TempDir()
	rt := newV6Runtime(dataRoot, dataRoot, "6.2.0", nil)
	if rt == nil {
		t.Fatal("newV6Runtime returned nil")
	}
	t.Cleanup(func() {
		_ = rt.Close()
	})

	iso := rt.IsolationStatus()
	if iso.Error != "" {
		t.Fatalf("unexpected isolation init error: %s", iso.Error)
	}
	if iso.Lockdown.Enabled || iso.Lockdown.State != lockdown.StateDisabled {
		t.Fatalf("lockdown initial status = %+v, want Enabled=false State=DISABLED", iso.Lockdown)
	}
	if !iso.ParserCells.Enabled || !iso.ParserCells.TickerRunning {
		t.Fatalf("parserCells initial status = %+v, want Enabled=true TickerRunning=true", iso.ParserCells)
	}
	if len(iso.ParserCells.Profiles) == 0 || iso.ParserCells.Profiles[0] != "document" {
		t.Fatalf("parserCells profiles = %v, want [document]", iso.ParserCells.Profiles)
	}

	if err := rt.Close(); err != nil {
		t.Fatalf("Close() returned error: %v", err)
	}
	after := rt.IsolationStatus()
	if !after.ParserCells.Closed || after.ParserCells.TickerRunning {
		t.Fatalf("parserCells status after Close = %+v, want Closed=true TickerRunning=false", after.ParserCells)
	}
}

func TestResolveLoadedDriverDiskPathCrashDumpClones(t *testing.T) {
	dir := t.TempDir()
	realStorport := filepath.Join(dir, "storport.sys")
	realStornvme := filepath.Join(dir, "stornvme.sys")
	if err := os.WriteFile(realStorport, []byte("MZ"), 0o600); err != nil {
		t.Fatalf("write storport.sys: %v", err)
	}
	if err := os.WriteFile(realStornvme, []byte("MZ"), 0o600); err != nil {
		t.Fatalf("write stornvme.sys: %v", err)
	}

	if got := resolveLoadedDriverDiskPath(filepath.Join(dir, "dump_stornvme.sys")); got != realStornvme {
		t.Fatalf("dump_stornvme resolved = %q, want %q", got, realStornvme)
	}
	if got := resolveLoadedDriverDiskPath(filepath.Join(dir, "dump_dumpstorport.sys")); got != realStorport {
		t.Fatalf("dump_dumpstorport resolved = %q, want %q", got, realStorport)
	}
	if got := resolveLoadedDriverDiskPath(realStorport); got != realStorport {
		t.Fatalf("existing real driver altered to %q", got)
	}
}
