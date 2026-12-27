// STATUS: DIAMANT VGT SUPREME
package app

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/windows/internal/startup"
)

const (
	legacyUpgradeReason       = "authorized installer upgrade migration from legacy pre-6.0.0 evidence ledger"
	legacyEd25519SigHexLength = 128 // 64-byte Ed25519 signature (6.x) vs 9254-hex ML-DSA-87 (7.0.0)
)

// PrepareUpgrade runs inside the signed installer transaction before the Windows
// service starts. It preserves strict fail-closed runtime semantics in evidence.Open
// while explicitly migrating legacy pre-6.0.0 ledgers (where checkpoints were only
// emitted every 256 records and no high-water anchor existed yet) through the
// audited RecoverCheckpointAnchors path, then verifies a full App startup dry-check.
func PrepareUpgrade(root, version string) error {
	programData := os.Getenv("ProgramData")
	if programData == "" || !filepath.IsAbs(programData) {
		return errors.New("ProgramData is unavailable")
	}
	dataRoot := filepath.Join(programData, "VGT", "GeDefense")
	evidencePath := filepath.Join(dataRoot, "evidence.jsonl")
	evidenceKeyPath := filepath.Join(dataRoot, "evidence.key")
	startupPath := filepath.Join(dataRoot, "startup-state.json")

	// Existing installations with a persisted startup-state file must not
	// re-trigger the first-run setup wizard after updates.
	if !isMissingFile(startupPath) {
		if gate, gateErr := startup.Open(startupPath); gateErr == nil {
			if preserveErr := gate.PreserveSetupOnUpgrade("business", version); preserveErr != nil {
				return fmt.Errorf("startup setup upgrade migration: %w", preserveErr)
			}
		}
	}

	if err := migrateLegacyV6Ed25519EvidenceEpoch(dataRoot); err != nil {
		return fmt.Errorf("v6-to-v7 evidence epoch migration: %w", err)
	}
	if err := migrateLegacyV6Ed25519TitanEpoch(filepath.Join(dataRoot, "titan", "evidence")); err != nil {
		return fmt.Errorf("v6-to-v7 titan epoch migration: %w", err)
	}
	if err := migrateLegacyEvidenceIfEligible(evidencePath, evidenceKeyPath); err != nil {
		return fmt.Errorf("evidence upgrade migration: %w", err)
	}

	application, err := New(root, version)
	if err != nil {
		return fmt.Errorf("service initialization precheck: %w", err)
	}
	if closeErr := application.Close(); closeErr != nil {
		return fmt.Errorf("service precheck cleanup: %w", closeErr)
	}
	return nil
}

// PreserveSetupOnUpgrade marks first-run setup as completed when an authorized
// installer confirms an existing prior GeDefense installation was upgraded.
func PreserveSetupOnUpgrade(version string) error {
	programData := os.Getenv("ProgramData")
	if programData == "" || !filepath.IsAbs(programData) {
		return errors.New("ProgramData is unavailable")
	}
	startupPath := filepath.Join(programData, "VGT", "GeDefense", "startup-state.json")
	gate, err := startup.Open(startupPath)
	if err != nil {
		return fmt.Errorf("open startup state: %w", err)
	}
	return gate.PreserveSetupOnUpgrade("business", version)
}

// MigrateLegacyEvidenceOnStartup runs at service startup (as LocalSystem) before
// app.New so that a pre-6.0.0 evidence ledger (<256 records without checkpoint or
// high-water files) is migrated even if an earlier upgrade step skipped it.
func MigrateLegacyEvidenceOnStartup() error {
	programData := os.Getenv("ProgramData")
	if programData == "" || !filepath.IsAbs(programData) {
		return nil
	}
	dataRoot := filepath.Join(programData, "VGT", "GeDefense")
	if err := migrateLegacyV6Ed25519EvidenceEpoch(dataRoot); err != nil {
		return err
	}
	if err := migrateLegacyV6Ed25519TitanEpoch(filepath.Join(dataRoot, "titan", "evidence")); err != nil {
		return err
	}
	return migrateLegacyEvidenceIfEligible(
		filepath.Join(dataRoot, "evidence.jsonl"),
		filepath.Join(dataRoot, "evidence.key"),
	)
}

// migrateLegacyV6Ed25519EvidenceEpoch performs a forensics-preserving cutover
// when upgrading from GeDefense 6.x (Ed25519 evidence checkpoints) to V7
// (pure FIPS 204 ML-DSA-87). It NEVER deletes evidence and NEVER triggers on a
// V7 ML-DSA-87 store: only objective 6.x Ed25519 checkpoint signatures (128 hex
// chars) in evidence.jsonl.checkpoints.jsonl (or a .corrupt-* copy already
// quarantined by an earlier 7.0.0 upgrade attempt) or a legacy
// keys/evidence-signing.key without any ML-DSA-87 checkpoint store qualify.
func migrateLegacyV6Ed25519EvidenceEpoch(dataRoot string) error {
	entries, err := os.ReadDir(dataRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var evidenceFiles []string
	var hasLegacyEd25519Checkpoint bool
	var hasLiveCheckpointStore bool
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name != "evidence.jsonl" && !strings.HasPrefix(name, "evidence.jsonl.") {
			continue
		}
		evidenceFiles = append(evidenceFiles, name)
		full := filepath.Join(dataRoot, name)
		if name == "evidence.jsonl.checkpoints.jsonl" {
			hasLiveCheckpointStore = true
			if fileHasLegacyEd25519Signature(full) {
				hasLegacyEd25519Checkpoint = true
			}
		} else if strings.HasPrefix(name, "evidence.jsonl.checkpoints.jsonl.corrupt-") {
			if fileHasLegacyEd25519Signature(full) {
				hasLegacyEd25519Checkpoint = true
			}
		}
	}
	if len(evidenceFiles) == 0 {
		return nil
	}
	legacyKeyPath := filepath.Join(dataRoot, "keys", "evidence-signing.key")
	mldsaKeyPath := filepath.Join(dataRoot, "keys", "evidence-signing.mldsa87.key")
	legacyKeyPresent := !isMissingFile(legacyKeyPath)
	if !hasLegacyEd25519Checkpoint {
		// Only also trigger from the legacy key when no live V7 checkpoint store
		// exists and either the ML-DSA-87 key is brand-new/absent or a corrupt
		// pre-V7 quarantine already happened.
		if !legacyKeyPresent || (hasLiveCheckpointStore && !isMissingFile(mldsaKeyPath)) {
			return nil
		}
		if hasLiveCheckpointStore {
			return nil
		}
	}
	stamp := time.Now().UTC().Format("20060102T150405.000000000Z")
	archiveDir := filepath.Join(dataRoot, "legacy-v6-ed25519-evidence-"+stamp)
	if err := os.MkdirAll(archiveDir, 0o700); err != nil {
		return err
	}
	for _, name := range evidenceFiles {
		src := filepath.Join(dataRoot, name)
		dst := filepath.Join(archiveDir, name)
		if err := os.Rename(src, dst); err != nil {
			return fmt.Errorf("archive legacy evidence %s: %w", name, err)
		}
	}
	note := fmt.Sprintf("GeDefense Windows V7 (7.0.0) crypto-epoch cutover\nArchived at: %s\nReason: legacy 6.x Ed25519 evidence checkpoints/archives preserved intact; fresh ML-DSA-87 evidence epoch started.\nFiles: %s\n",
		stamp, strings.Join(evidenceFiles, ", "))
	_ = os.WriteFile(filepath.Join(archiveDir, "MIGRATION.txt"), []byte(note), 0o600)
	return nil
}

// migrateLegacyV6Ed25519TitanEpoch performs the matching forensics-preserving
// cutover for Titan's journal/archives directory when upgrading from GeDefense
// 6.x (Ed25519 archive manifests & checkpoints, 128 hex chars) to V7 (pure
// FIPS 204 ML-DSA-87, 9254 hex chars). Operator policy.json, quarantine/,
// permits/ and keys/ remain untouched.
func migrateLegacyV6Ed25519TitanEpoch(titanRoot string) error {
	entries, err := os.ReadDir(titanRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	hasLegacy := false
	archivesDir := filepath.Join(titanRoot, "archives")
	if archiveEntries, aErr := os.ReadDir(archivesDir); aErr == nil {
		for _, ae := range archiveEntries {
			if ae.IsDir() || !strings.HasPrefix(ae.Name(), "archive-") || !strings.HasSuffix(ae.Name(), ".json") {
				continue
			}
			if fileHasLegacyEd25519Signature(filepath.Join(archivesDir, ae.Name())) {
				hasLegacy = true
				break
			}
		}
	}
	var rootMoves []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() {
			continue
		}
		if name == "events.jsonl" || name == "checkpoints.jsonl" || strings.HasPrefix(name, "checkpoints.jsonl.") {
			rootMoves = append(rootMoves, name)
			if !hasLegacy && (name == "checkpoints.jsonl" || strings.HasPrefix(name, "checkpoints.jsonl.")) {
				if fileHasLegacyEd25519Signature(filepath.Join(titanRoot, name)) {
					hasLegacy = true
				}
			}
		}
	}
	if !hasLegacy {
		return nil
	}
	stamp := time.Now().UTC().Format("20060102T150405.000000000Z")
	destDir := filepath.Join(titanRoot, "legacy-v6-ed25519-journal-"+stamp)
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return err
	}
	if info, statErr := os.Stat(archivesDir); statErr == nil && info.IsDir() {
		if err := os.Rename(archivesDir, filepath.Join(destDir, "archives")); err != nil {
			return fmt.Errorf("archive legacy titan archives: %w", err)
		}
	}
	for _, name := range rootMoves {
		if err := os.Rename(filepath.Join(titanRoot, name), filepath.Join(destDir, name)); err != nil {
			return fmt.Errorf("archive legacy titan file %s: %w", name, err)
		}
	}
	note := fmt.Sprintf("GeDefense Windows V7 (7.0.0) Titan crypto-epoch cutover\nArchived at: %s\nReason: legacy 6.x Ed25519 Titan archive manifests/checkpoints preserved intact; fresh ML-DSA-87 Titan journal started.\n", stamp)
	_ = os.WriteFile(filepath.Join(destDir, "MIGRATION.txt"), []byte(note), 0o600)
	return nil
}

func fileHasLegacyEd25519Signature(path string) bool {
	if raw, err := os.ReadFile(path); err == nil && len(raw) <= 256<<10 {
		var single struct {
			Signature string `json:"signatureEd25519"`
		}
		if json.Unmarshal(raw, &single) == nil && len(single.Signature) == legacyEd25519SigHexLength {
			return true
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4<<10), 128<<10)
	for i := 0; i < 8 && scanner.Scan(); i++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec struct {
			Signature string `json:"signatureEd25519"`
		}
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		if len(rec.Signature) == legacyEd25519SigHexLength {
			return true
		}
	}
	return false
}

func migrateLegacyEvidenceIfEligible(evidencePath, keyPath string) error {
	if _, err := os.Lstat(evidencePath); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}

	// Fast path: if either post-6.0.0 anchor file already exists, legacy
	// migration is never eligible; let app.New perform the single authoritative
	// evidence.Open verification instead of scanning the full ledger twice.
	checkpointPath := filepath.Clean(evidencePath) + ".checkpoints.jsonl"
	highWaterPath := filepath.Clean(evidencePath) + ".highwater.json"
	if !isMissingFile(checkpointPath) || !isMissingFile(highWaterPath) {
		return nil
	}

	ledger, err := evidence.Open(evidencePath, keyPath)
	if err == nil {
		return ledger.Close()
	}
	if !errors.Is(err, evidence.ErrEvidenceCheckpointAnchorMissing) {
		return err
	}

	// Only a true pre-6.0.0 legacy ledger (never had a checkpoint store AND
	// never had a high-water anchor file) is auto-migrated during the signed
	// installer upgrade. If either anchor file exists (e.g. corrupt/deleted
	// partially after 6.0.0 already ran), fail closed and require explicit
	// operator recovery.
	_, recoverErr := evidence.RecoverCheckpointAnchors(evidencePath, keyPath, evidence.Options{}, legacyUpgradeReason)
	return recoverErr
}

func isMissingFile(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}
