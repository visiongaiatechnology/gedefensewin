// STATUS: DIAMANT VGT SUPREME
package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHasWeakAMSIProviderDACL(t *testing.T) {
	strict := "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)(A;;0x1200a9;;;AC)"
	if weak, reason := hasWeakAMSIProviderDACL(strict); weak {
		t.Fatalf("expected strict DACL to pass, got weak=%q", reason)
	}
	weakCases := []string{
		"D:P(A;;FA;;;SY)(A;;FA;;;BU)",
		"D:P(A;;FA;;;SY)(A;;0x1201bf;;;AU)",
		"D:P(A;;GA;;;WD)",
		"D:P(A;;FW;;;AC)",
		"D:P(A;;0x00040000;;;BU)", // WRITE_DAC
		"O:SYG:SY",                // missing DACL
	}
	for _, sddl := range weakCases {
		if weak, _ := hasWeakAMSIProviderDACL(sddl); !weak {
			t.Fatalf("expected weak DACL to be rejected: %s", sddl)
		}
	}
}

func TestLoadPinnedAMSIHash(t *testing.T) {
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	want := strings.Repeat("a1", 32)
	pinFile := filepath.Join(keyDir, amsiPinFileName)
	if err := os.WriteFile(pinFile, []byte(want+"  VgtAmsiProvider.dll\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadPinnedAMSIHash(dir, "")
	if err != nil || got != want {
		t.Fatalf("got=(%q, %v) want=%q", got, err, want)
	}
	if err := os.WriteFile(pinFile, []byte("not-a-hash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPinnedAMSIHash(dir, ""); err == nil {
		t.Fatal("expected invalid pin file to fail")
	}
}
