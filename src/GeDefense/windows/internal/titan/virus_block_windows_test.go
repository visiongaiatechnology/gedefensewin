// STATUS: DIAMANT VGT SUPREME
//go:build windows

package titan

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestVirusBlockedErrorClassificationAndRemoval(t *testing.T) {
	if !isVirusBlockedError(fmt.Errorf("wrap: %w", syscall.Errno(225))) {
		t.Fatal("ERROR_VIRUS_INFECTED (225) must be recognized")
	}
	if !isVirusBlockedError(syscall.Errno(226)) {
		t.Fatal("ERROR_VIRUS_DELETED (226) must be recognized")
	}
	if isVirusBlockedError(syscall.Errno(32)) || isVirusBlockedError(os.ErrNotExist) {
		t.Fatal("unrelated errors must not match virus block codes")
	}

	dir := t.TempDir()
	if err := removeRegularInfectedFile(dir); err == nil {
		t.Fatal("removeRegularInfectedFile must refuse directories")
	}
	target := filepath.Join(dir, "sample.bin")
	if err := os.WriteFile(target, []byte("benign-test"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeRegularInfectedFile(target); err != nil {
		t.Fatalf("expected regular file removal, got %v", err)
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected target removed, got %v", err)
	}

	obs := Observation{
		Type:     EventFileCreated,
		Detail:   "OS-/Defender-Filter hat Malware-Datei blockiert",
		Response: Response{Action: "DELETE_INFECTED", State: "REMOVED"},
		Object: Object{
			Kind:     ObjectFile,
			Path:     `C:\ProgramData\HardRed\sandbox\eicar-test.com`,
			Name:     "eicar-test.com",
			FileType: "EXECUTABLE",
			Change:   malwareSignatureMatchChange,
		},
	}
	auth := Evaluate(Policy{Mode: ModeStrict, AutoQuarantine: true}, nil, obs, time.Now().UTC(), 0)
	if auth.Status != TrustCompromised || auth.RiskScore != 100 || auth.AutoQuarantine {
		t.Fatalf("DELETE_INFECTED must remain COMPROMISED/100 without redundant vault autoQuarantine, got %+v", auth)
	}
}
