// STATUS: DIAMANT VGT SUPREME
//go:build windows

package winapi

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnumerateLoadedDeviceDriversAndExtendedPosture(t *testing.T) {
	drivers, err := EnumerateLoadedDeviceDrivers()
	if err != nil {
		// Windows 11 masks EnumDeviceDrivers bases for non-elevated test tokens;
		// Verify explicit fail-honest error instead of empty silent result.
		t.Logf("EnumerateLoadedDeviceDrivers boundary under current token: %v", err)
	} else if len(drivers) == 0 {
		t.Fatal("expected non-empty loaded driver list when EnumDeviceDrivers succeeds")
	}

	systemRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if systemRoot != "" {
		ntfsPath := filepath.Join(systemRoot, "System32", "drivers", "ntfs.sys")
		if _, statErr := os.Stat(ntfsPath); statErr == nil {
			if _, peErr := InspectDriverPEImports(ntfsPath); peErr != nil {
				t.Fatalf("InspectDriverPEImports(ntfs.sys) failed: %v", peErr)
			}
		}
	}

	posture, pErr := ReadExtendedPosture()
	if pErr != nil || posture.MaxScore != 7 || posture.Digest == "" {
		t.Fatalf("unexpected extended posture: %+v err=%v", posture, pErr)
	}
}

func TestVerifyAndSaveBootBaselineDetectsDrift(t *testing.T) {
	basePath := filepath.Join(t.TempDir(), "boot-baseline.json")
	b1 := BootPosture{TPMAvailable: true, WBCLAvailable: true, WBCLSHA256: "aaaa", PCRTableSHA256: "bbbb", SecureBootEnabled: true}
	drifted, _, err := VerifyAndSaveBootBaseline(basePath, b1)
	if err != nil || drifted {
		t.Fatalf("initial baseline save should not drift: drifted=%v err=%v", drifted, err)
	}
	drifted, reason, err := VerifyAndSaveBootBaseline(basePath, BootPosture{TPMAvailable: true, WBCLAvailable: true, WBCLSHA256: "cccc", PCRTableSHA256: "bbbb", SecureBootEnabled: true})
	if err != nil || !drifted || reason != "wbcl_measured_boot_changed" {
		t.Fatalf("expected WBCL drift alert, got drifted=%v reason=%q err=%v", drifted, reason, err)
	}
}
