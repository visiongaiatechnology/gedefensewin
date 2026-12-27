// STATUS: DIAMANT VGT SUPREME
package permits

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/pqc"
)

func TestPermitV1SigningNonSuppressibleAndBinaryInvalidation(t *testing.T) {
	priv, _, err := pqc.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	broker, err := Open(filepath.Join(t.TempDir(), "permits.json"), priv)
	if err != nil {
		t.Fatal(err)
	}
	broker.now = func() time.Time { return now }

	// Non-suppressible rules must be rejected at issuance AND never suppressed at lookup.
	if _, err := broker.Issue(PermitV1{
		TrustLevel: TrustAuthorized,
		Scope:      Scope{Rules: []string{"XDR.CREDENTIAL_READ_BLOCKED"}},
	}); err == nil {
		t.Fatal("expected non-suppressible rule to fail permit issuance")
	}
	if broker.Allows("MALWARE.TROJAN", "exec", `C:\Temp\a.exe`, "") {
		t.Fatal("MALWARE.* must never be suppressible")
	}

	// Signed AUTHORIZED permit works until SHA-256 binary_changed triggers invalidation.
	issued, err := broker.Issue(PermitV1{
		TrustLevel:       TrustAuthorized,
		Path:             `C:\Dev\tool.exe`,
		SHA256:           "aaaa1111",
		Scope:            Scope{Rules: []string{"CAPABILITY.CAMERA"}},
		AutoInvalidateOn: []string{"binary_changed"},
	})
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	if issued.Signature == "" || issued.Signature == "absent" {
		t.Fatalf("expected ML-DSA-87 signature, got %q", issued.Signature)
	}
	if !broker.Allows("CAPABILITY.CAMERA", "capability", `C:\Dev\tool.exe`, "aaaa1111") {
		t.Fatal("expected signed permit to allow matching SHA256")
	}
	if broker.Allows("CAPABILITY.CAMERA", "capability", `C:\Dev\tool.exe`, "bbbb2222") {
		t.Fatal("expected binary_changed mismatch to revoke/deny permit")
	}
	// Subsequent check with old hash must also deny because permit was auto-revoked.
	if broker.Allows("CAPABILITY.CAMERA", "capability", `C:\Dev\tool.exe`, "aaaa1111") {
		t.Fatal("expected auto-invalidated permit to stay revoked")
	}
}
