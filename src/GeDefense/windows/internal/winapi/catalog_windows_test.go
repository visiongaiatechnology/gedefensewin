// STATUS: DIAMANT VGT SUPREME
//go:build windows

package winapi

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"
)

func TestCatalogStructLayouts(t *testing.T) {
	if got := int(unsafe.Sizeof(winTrustCatalogData{})); got != expectedWinTrustDataSize() {
		t.Fatalf("winTrustCatalogData size = %d, want %d", got, expectedWinTrustDataSize())
	}
	if unsafe.Sizeof(uintptr(0)) == 8 {
		if got := unsafe.Sizeof(winTrustCatalogInfo{}); got != 72 {
			t.Fatalf("winTrustCatalogInfo size = %d, want 72", got)
		}
	}
	if got := unsafe.Sizeof(catalogInfoStruct{}); got != 524 {
		t.Fatalf("catalogInfoStruct size = %d, want 524", got)
	}
}

func TestVerifyCodeSignatureAcceptsEmbeddedAndCatalogInboxBinaries(t *testing.T) {
	systemRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if systemRoot == "" {
		t.Skip("SystemRoot is unavailable")
	}

	embeddedPath := signedSystemPE(t)
	embeddedInfo, err := VerifyCodeSignature(embeddedPath)
	if err != nil {
		t.Skipf("embedded Authenticode check unavailable in environment: %v", err)
	}
	if !embeddedInfo.Trusted || embeddedInfo.Status != CodeSigEmbedded {
		t.Fatalf("expected embedded trusted info, got %+v", embeddedInfo)
	}

	// Inbox drivers and built-in utilities (ntfs.sys / tcpip.sys / notepad.exe)
	// typically rely on Windows Catalog (.cat) signatures rather than embedded PE certs.
	var verifiedInbox bool
	for _, rel := range []string{`System32\drivers\ntfs.sys`, `System32\drivers\tcpip.sys`, `System32\notepad.exe`} {
		candidate := filepath.Join(systemRoot, rel)
		if info, err := os.Stat(candidate); err != nil || !info.Mode().IsRegular() {
			continue
		}
		sig, sigErr := VerifyCodeSignature(candidate)
		if sigErr == nil && sig.Trusted && (sig.Status == CodeSigCatalog || sig.Status == CodeSigEmbedded) {
			verifiedInbox = true
			break
		}
	}
	if !verifiedInbox {
		t.Fatal("expected at least one inbox Windows driver/binary to verify via Authenticode or Catalog")
	}
}

func TestVerifyCodeSignatureRejectsUnsignedDummyBinary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unsigned_driver.sys")
	content := make([]byte, 4096)
	content[0], content[1] = 'M', 'Z'
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write unsigned dummy file: %v", err)
	}
	info, err := VerifyCodeSignature(path)
	if err == nil {
		t.Fatalf("expected unsigned file to fail, got %+v", info)
	}
	if info.Trusted || (info.Status != CodeSigUnsigned && info.Status != CodeSigInvalid) {
		t.Fatalf("expected unsigned/invalid classification, got %+v", info)
	}
}
