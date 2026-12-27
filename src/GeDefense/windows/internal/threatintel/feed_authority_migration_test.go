// STATUS: DIAMANT VGT SUPREME
package threatintel

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/pqc"
)

func TestEnsureHostFeedAuthorityMigratesLegacyHostEd25519Keyring(t *testing.T) {
	root := t.TempDir()
	keysDir := filepath.Join(root, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Seed a legacy V6.x 32-byte Ed25519 host keyring + authority doc + monotonic state.
	legacyPub := make([]byte, legacyEd25519PublicKeySize)
	if _, err := rand.Read(legacyPub); err != nil {
		t.Fatal(err)
	}
	legacyKeyring := feedAuthorityKeyring{
		SchemaVersion: feedAuthorityKeyringSchema,
		Keys: []feedAuthorityKey{{
			KeyID:           hostFeedAuthorityKeyID,
			PublicKeyBase64: base64.RawStdEncoding.EncodeToString(legacyPub),
		}},
	}
	krRaw, err := json.Marshal(legacyKeyring)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(feedAuthorityKeyringPath(root), append(krRaw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyDoc := map[string]any{
		"schemaVersion":    1,
		"sequence":         407,
		"keyId":            hostFeedAuthorityKeyID,
		"generatedUtc":     time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339Nano),
		"feeds":            []any{},
		"signatureEd25519": hex.EncodeToString(make([]byte, 64)),
	}
	docRaw, err := json.Marshal(legacyDoc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(feedAuthorityDocPath(root), append(docRaw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	stateRaw := []byte(`{"schemaVersion":1,"lastSequence":407,"lastGeneratedUtc":"2026-12-25T10:30:40.2659095Z"}` + "\n")
	if err := os.WriteFile(feedAuthorityStatePath(root), stateRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := EnsureHostFeedAuthority(root); err != nil {
		t.Fatalf("EnsureHostFeedAuthority failed: %v", err)
	}

	// Legacy files must be backed up, state preserved for monotonic sequence.
	if _, err := os.Stat(feedAuthorityKeyringPath(root) + ".ed25519-bak"); err != nil {
		t.Fatalf("expected keyring backup: %v", err)
	}
	if _, err := os.Stat(feedAuthorityDocPath(root) + ".ed25519-bak"); err != nil {
		t.Fatalf("expected authority doc backup: %v", err)
	}
	if _, err := os.Stat(feedAuthorityDocPath(root)); !os.IsNotExist(err) {
		t.Fatalf("expected legacy Ed25519 doc to be removed after backup, err=%v", err)
	}

	// New keyring must load cleanly as ML-DSA-87 and keep host authority active.
	keys, configured, err := loadFeedAuthorityKeyring(root)
	if err != nil || !configured {
		t.Fatalf("migrated keyring rejected: configured=%v err=%v", configured, err)
	}
	if pub := keys[hostFeedAuthorityKeyID]; pub == nil || len(pub.Encode()) != pqc.MLDSA87PublicKeySize {
		t.Fatalf("migrated keyring missing valid ML-DSA-87 host public key")
	}

	mgr, err := NewManager(root)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if !mgr.authorityEnforcementAvailable() || !mgr.hostAuthorityActive() {
		t.Fatalf("host authority should be active after migration: status=%+v", mgr.Status())
	}

	// Sequence must remain monotonic (407 -> 408) without resetting anti-rollback state.
	src, _ := sourceByKey("feodo")
	doc, err := mgr.signAndPersistHostAuthority(time.Now().UTC(), map[string]sourceSnapshot{
		src.Key: {
			SchemaVersion: SchemaVersion,
			Key:           src.Key,
			GeneratedUTC:  time.Now().UTC(),
			Action:        src.Action,
			Indicators:    []string{"198.51.100.1/32"},
		},
	})
	if err != nil {
		t.Fatalf("signAndPersistHostAuthority failed: %v", err)
	}
	if doc.Sequence != 408 {
		t.Fatalf("expected monotonic sequence 408, got %d", doc.Sequence)
	}
}

func TestEnsureHostFeedAuthorityPreservesExternalAndInvalidKeyrings(t *testing.T) {
	pub32 := base64.RawStdEncoding.EncodeToString(make([]byte, legacyEd25519PublicKeySize))
	cases := []struct {
		name string
		body string
	}{
		{
			name: "external-key-id",
			body: `{"schemaVersion":1,"keys":[{"keyId":"external-release-key","publicKeyBase64":"` + pub32 + `"}]}` + "\n",
		},
		{
			name: "multi-key-ring",
			body: `{"schemaVersion":1,"keys":[{"keyId":"vgt-host-sovereign-v1","publicKeyBase64":"` + pub32 + `"},{"keyId":"second-key","publicKeyBase64":"` + pub32 + `"}]}` + "\n",
		},
		{
			name: "wrong-key-length",
			body: `{"schemaVersion":1,"keys":[{"keyId":"vgt-host-sovereign-v1","publicKeyBase64":"` + base64.RawStdEncoding.EncodeToString(make([]byte, 16)) + `"}]}` + "\n",
		},
		{
			name: "corrupt-json",
			body: "{not-json\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "keys"), 0o700); err != nil {
				t.Fatal(err)
			}
			krPath := feedAuthorityKeyringPath(root)
			if err := os.WriteFile(krPath, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := EnsureHostFeedAuthority(root); err != nil {
				t.Fatalf("EnsureHostFeedAuthority failed: %v", err)
			}
			after, err := os.ReadFile(krPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != tc.body {
				t.Fatalf("keyring %s was unexpectedly modified", tc.name)
			}
			if _, err := os.Stat(krPath + ".ed25519-bak"); !os.IsNotExist(err) {
				t.Fatalf("backup should not be created for %s", tc.name)
			}
		})
	}
}

func TestFailIncludesBoundedCause(t *testing.T) {
	root := t.TempDir()
	mgr, err := NewManager(root)
	if err != nil {
		t.Fatal(err)
	}
	mgr.fail(time.Now().UTC(), os.ErrPermission)
	got := mgr.Status().Error
	if got == "" || got == "synchronization failed; validated last-known-good data remains active when available" {
		t.Fatalf("expected bounded cause in status error, got %q", got)
	}
}
