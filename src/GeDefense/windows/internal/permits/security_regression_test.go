// STATUS: DIAMANT VGT SUPREME
package permits

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/pqc"
)

func TestPermitCanonicalSignatureCoversPathPrefixesAndAutoInvalidate(t *testing.T) {
	kp, _, err := pqc.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	broker, err := Open(filepath.Join(t.TempDir(), "permits.json"), kp)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	issued, err := broker.Issue(PermitV1{
		TrustLevel:       TrustAuthorized,
		SHA256:           "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Scope:            Scope{PathPrefixes: []string{`C:\Safe\App\`}},
		AutoInvalidateOn: []string{"binary_changed"},
		ValidFrom:        now.Add(-time.Minute),
		ValidUntil:       now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Tampering with PathPrefixes must invalidate the ML-DSA-87 signature.
	broker.mu.Lock()
	tampered := broker.permits[issued.PermitID]
	tampered.Scope.PathPrefixes = []string{`C:\`}
	broker.permits[issued.PermitID] = tampered
	broker.mu.Unlock()
	if broker.Allows("TEST.RULE", "byovd", `C:\Evil\payload.sys`, issued.SHA256) {
		t.Fatal("tampered PathPrefixes bypassed ML-DSA-87 permit verification")
	}

	// Tampering with AutoInvalidateOn must also fail signature check.
	broker.mu.Lock()
	tampered2 := issued
	tampered2.AutoInvalidateOn = nil
	broker.permits[issued.PermitID] = tampered2
	broker.mu.Unlock()
	if broker.Allows("TEST.RULE", "byovd", `C:\Safe\App\tool.exe`, issued.SHA256) {
		t.Fatal("tampered AutoInvalidateOn bypassed ML-DSA-87 permit verification")
	}
}
