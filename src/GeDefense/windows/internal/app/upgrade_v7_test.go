// STATUS: DIAMANT VGT SUPREME
package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMigrateLegacyV6Ed25519EvidenceEpoch(t *testing.T) {
	legacyCP := `{"schemaVersion":1,"kind":"TIP","sequence":100,"lastMac":"` + strings.Repeat("a", 64) + `","createdUtc":"2026-12-01T00:00:00Z","publicKeySha256":"` + strings.Repeat("b", 64) + `","signatureEd25519":"` + strings.Repeat("c", 128) + `"}` + "\n"

	// Case 1: active 6.3.0 Ed25519 checkpoint store + rotated archive
	dir1 := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir1, "evidence.jsonl"), []byte("{}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir1, "evidence.jsonl.000000000010-000000000020.jsonl"), []byte("{}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir1, "evidence.jsonl.checkpoints.jsonl"), []byte(legacyCP), 0o600)
	_ = os.WriteFile(filepath.Join(dir1, "settings.json"), []byte(`{"keep":true}`), 0o600)

	if err := migrateLegacyV6Ed25519EvidenceEpoch(dir1); err != nil {
		t.Fatalf("migrate case 1: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir1, "evidence.jsonl")); !os.IsNotExist(err) {
		t.Fatal("expected live legacy evidence.jsonl to be moved to forensics archive")
	}
	if _, err := os.Stat(filepath.Join(dir1, "settings.json")); err != nil {
		t.Fatal("settings.json must remain untouched")
	}
	entries, _ := os.ReadDir(dir1)
	foundArchive := false
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), "legacy-v6-ed25519-evidence-") {
			foundArchive = true
			if _, err := os.Stat(filepath.Join(dir1, e.Name(), "MIGRATION.txt")); err != nil {
				t.Fatal("expected MIGRATION.txt in archive")
			}
		}
	}
	if !foundArchive {
		t.Fatal("expected forensics archive directory")
	}

	// Case 2: already-quarantined .corrupt-* file from prior failed 7.0.0 attempt
	dir2 := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir2, "evidence.jsonl"), []byte("{}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir2, "evidence.jsonl.000000000010-000000000020.jsonl"), []byte("{}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir2, "evidence.jsonl.checkpoints.jsonl.corrupt-20261225T152233Z"), []byte(legacyCP), 0o600)
	if err := migrateLegacyV6Ed25519EvidenceEpoch(dir2); err != nil {
		t.Fatalf("migrate case 2: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir2, "evidence.jsonl")); !os.IsNotExist(err) {
		t.Fatal("expected quarantined legacy epoch to be archived cleanly")
	}

	// Case 3: V7 ML-DSA-87 checkpoint (9254 hex chars) must NOT be archived
	dir3 := t.TempDir()
	v7CP := `{"schemaVersion":1,"kind":"TIP","sequence":5,"lastMac":"` + strings.Repeat("a", 64) + `","createdUtc":"2026-12-25T15:00:00Z","publicKeySha256":"` + strings.Repeat("b", 64) + `","signatureEd25519":"` + strings.Repeat("d", 9254) + `"}` + "\n"
	_ = os.WriteFile(filepath.Join(dir3, "evidence.jsonl"), []byte("{}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir3, "evidence.jsonl.checkpoints.jsonl"), []byte(v7CP), 0o600)
	if err := migrateLegacyV6Ed25519EvidenceEpoch(dir3); err != nil {
		t.Fatalf("migrate case 3: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir3, "evidence.jsonl")); err != nil {
		t.Fatal("V7 ML-DSA-87 evidence must NOT be archived")
	}
}

func TestMigrateLegacyV6Ed25519TitanEpoch(t *testing.T) {
	legacyManifest := "{\n  \"schemaVersion\": 1,\n  \"firstSequence\": 1,\n  \"lastSequence\": 10,\n  \"lastHash\": \"" + strings.Repeat("a", 64) + "\",\n  \"sha256\": \"" + strings.Repeat("b", 64) + "\",\n  \"createdUtc\": \"2026-12-01T00:00:00Z\",\n  \"publicKeySha256\": \"" + strings.Repeat("c", 64) + "\",\n  \"signatureEd25519\": \"" + strings.Repeat("d", 128) + "\"\n}\n"
	titanDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(titanDir, "archives"), 0o700)
	_ = os.WriteFile(filepath.Join(titanDir, "archives", "archive-000000000001-000000000010.json"), []byte(legacyManifest), 0o600)
	_ = os.WriteFile(filepath.Join(titanDir, "archives", "events.000000000001-000000000010.jsonl"), []byte("{}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(titanDir, "events.jsonl"), []byte("{}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(titanDir, "policy.json"), []byte(`{"mode":"STRICT"}`), 0o600)

	if err := migrateLegacyV6Ed25519TitanEpoch(titanDir); err != nil {
		t.Fatalf("migrate titan: %v", err)
	}
	if _, err := os.Stat(filepath.Join(titanDir, "archives")); !os.IsNotExist(err) {
		t.Fatal("expected legacy titan archives dir to be moved")
	}
	if _, err := os.Stat(filepath.Join(titanDir, "events.jsonl")); !os.IsNotExist(err) {
		t.Fatal("expected legacy titan events.jsonl to be moved")
	}
	if _, err := os.Stat(filepath.Join(titanDir, "policy.json")); err != nil {
		t.Fatal("policy.json must remain untouched")
	}

	// V7 ML-DSA-87 archive manifest (9254 hex chars) must NOT be archived.
	v7Dir := t.TempDir()
	v7Manifest := `{"schemaVersion":1,"firstSequence":1,"lastSequence":10,"lastHash":"` + strings.Repeat("a", 64) + `","sha256":"` + strings.Repeat("b", 64) + `","createdUtc":"2026-12-25T15:00:00Z","publicKeySha256":"` + strings.Repeat("c", 64) + `","signatureEd25519":"` + strings.Repeat("e", 9254) + `"}`
	_ = os.MkdirAll(filepath.Join(v7Dir, "archives"), 0o700)
	_ = os.WriteFile(filepath.Join(v7Dir, "archives", "archive-000000000001-000000000010.json"), []byte(v7Manifest), 0o600)
	if err := migrateLegacyV6Ed25519TitanEpoch(v7Dir); err != nil {
		t.Fatalf("migrate v7 titan: %v", err)
	}
	if _, err := os.Stat(filepath.Join(v7Dir, "archives", "archive-000000000001-000000000010.json")); err != nil {
		t.Fatal("V7 ML-DSA-87 titan archive must NOT be moved")
	}
}
