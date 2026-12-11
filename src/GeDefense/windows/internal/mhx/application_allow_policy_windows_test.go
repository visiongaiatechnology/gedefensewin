// STATUS: DIAMANT VGT SUPREME
//go:build windows

package mhx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

func applicationAllowTestEntry(path, digest string) ApplicationAllow {
	return ApplicationAllow{
		Path:     path,
		SHA256:   digest,
		Signer:   "CN=Microsoft Windows",
		AddedUTC: time.Now().UTC().Format(time.RFC3339Nano),
		Rule:     "VGT Sovereign Allow " + digest[:16],
	}
}

func sha256OfTestFile(t *testing.T, path string) string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer func() { _ = file.Close() }()
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		t.Fatalf("hash %s: %v", path, err)
	}
	return hex.EncodeToString(digest.Sum(nil))
}

func findQuarantine(t *testing.T, path string) bool {
	t.Helper()
	matches, err := filepath.Glob(path + ".corrupt-*")
	if err != nil {
		t.Fatalf("glob quarantine: %v", err)
	}
	if len(matches) != 1 {
		entries, _ := os.ReadDir(filepath.Dir(path))
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		t.Logf("quarantine glob=%v dir=%v", matches, names)
	}
	return len(matches) == 1
}

func TestApplicationAllowStoreMissingAndRoundTrip(t *testing.T) {
	root := t.TempDir()
	store := newApplicationAllowStore(root)
	ctx := context.Background()

	entries, repaired, missing, err := store.read(ctx)
	if err != nil || repaired || !missing || len(entries) != 0 {
		t.Fatalf("missing store read = %v/%v/%v/%v", entries, repaired, missing, err)
	}

	wanted := []ApplicationAllow{applicationAllowTestEntry(`C:\Windows\System32\notepad.exe`, strings.Repeat("ab", 32))}
	if err := store.write(ctx, wanted); err != nil {
		t.Fatalf("write store: %v", err)
	}
	entries, repaired, missing, err = store.read(ctx)
	if err != nil || repaired || missing {
		t.Fatalf("roundtrip flags = repaired=%v missing=%v err=%v", repaired, missing, err)
	}
	if len(entries) != 1 || entries[0].Path != wanted[0].Path || entries[0].SHA256 != wanted[0].SHA256 {
		t.Fatalf("roundtrip entries = %+v", entries)
	}
}

func TestApplicationAllowStoreQuarantinesCorruptDatabase(t *testing.T) {
	root := t.TempDir()
	store := newApplicationAllowStore(root)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.path, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, repaired, missing, err := store.read(context.Background())
	if err != nil {
		t.Fatalf("corrupt read error: %v", err)
	}
	if !repaired || missing || len(entries) != 0 {
		t.Fatalf("corrupt read flags = repaired=%v missing=%v entries=%d", repaired, missing, len(entries))
	}
	if !findQuarantine(t, store.path) {
		t.Fatal("corrupt database was not quarantined")
	}
}

func TestApplicationAllowStoreRejectsOversizedDatabase(t *testing.T) {
	root := t.TempDir()
	store := newApplicationAllowStore(root)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	oversized := bytesOfSize(applicationAllowMaxStoreBytes + 1)
	if err := os.WriteFile(store.path, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	entries, repaired, _, err := store.read(context.Background())
	if err != nil {
		t.Fatalf("oversize read error: %v", err)
	}
	if !repaired || len(entries) != 0 {
		t.Fatalf("oversize read = repaired=%v entries=%d", repaired, len(entries))
	}
	if !findQuarantine(t, store.path) {
		t.Fatal("oversized database was not quarantined")
	}
}

func bytesOfSize(size int) []byte {
	buffer := make([]byte, size)
	for index := range buffer {
		buffer[index] = 'x'
	}
	return buffer
}

func TestApplicationAllowStoreDropsInvalidEntries(t *testing.T) {
	root := t.TempDir()
	store := newApplicationAllowStore(root)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	document := `{"version":1,"updatedUtc":"2026-01-01T00:00:00Z","entries":[` +
		`{"path":"C:\\Windows\\System32\\notepad.exe","sha256":"` + strings.Repeat("ab", 32) + `","signer":"CN=Test","addedUtc":"2026-01-01T00:00:00Z","rule":"r1"},` +
		`{"path":"relative.exe","sha256":"` + strings.Repeat("cd", 32) + `","signer":"CN=Test","addedUtc":"2026-01-01T00:00:00Z","rule":"r2"}]}`
	if err := os.WriteFile(store.path, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, repaired, _, err := store.read(context.Background())
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !repaired || len(entries) != 1 || entries[0].Rule != "r1" {
		t.Fatalf("invalid entry handling = repaired=%v entries=%+v", repaired, entries)
	}
}

func TestVerifyApplicationAllowEntryWithSignedSystemBinary(t *testing.T) {
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		t.Skip("SystemRoot unavailable")
	}
	path := filepath.Join(systemRoot, "System32", "notepad.exe")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("signed system binary unavailable: %v", err)
	}
	digest := sha256OfTestFile(t, path)
	entry := applicationAllowTestEntry(path, digest)
	if _, err := verifyApplicationAllowEntry(entry); err != nil {
		t.Fatalf("valid signed entry rejected: %v", err)
	}
	tampered := entry
	tampered.SHA256 = strings.Repeat("0", 64)
	if _, err := verifyApplicationAllowEntry(tampered); err == nil {
		t.Fatal("hash drift was accepted")
	}
	relative := entry
	relative.Path = `System32\notepad.exe`
	if _, err := verifyApplicationAllowEntry(relative); err == nil {
		t.Fatal("relative allow path was accepted")
	}
}

func TestVerifyApplicationAllowEntryRejectsUnsignedBinary(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "unsigned.exe")
	if err := os.WriteFile(path, []byte("MZ-not-a-signed-binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := sha256OfTestFile(t, path)
	if _, err := verifyApplicationAllowEntry(applicationAllowTestEntry(path, digest)); err == nil {
		t.Fatal("unsigned executable was accepted into the allow list")
	}
}

func TestSyncApplicationAllowPolicyIdempotentWithoutOwnedRules(t *testing.T) {
	engine := &Engine{root: t.TempDir()}
	store := newApplicationAllowStore(engine.root)
	ctx := context.Background()
	// Never mutate a pre-existing group in a test: if this host already owns
	// rules, the live non-admin path cannot prove reconciliation safely.
	existing, err := engine.firewallEngine().ProgramRules(ctx, applicationAllowGroupName)
	if err != nil {
		t.Skipf("native firewall read unavailable: %v", err)
	}
	if len(existing) != 0 {
		t.Skipf("host already owns %d application-allow firewall rules", len(existing))
	}
	if err := store.write(ctx, nil); err != nil {
		t.Fatalf("write empty store: %v", err)
	}
	started := time.Now()
	result, err := engine.syncApplicationAllowPolicy(ctx)
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("idempotent sync failed: %v", err)
	}
	t.Logf("native allow sync (empty store, no drift): %s", elapsed)
	if result.Count != 0 || len(result.Entries) != 0 {
		t.Fatalf("empty allow list result = %+v", result)
	}
	again, err := engine.syncApplicationAllowPolicy(ctx)
	if err != nil {
		t.Fatalf("second idempotent sync failed: %v", err)
	}
	if again.Count != 0 {
		t.Fatalf("second sync count = %d", again.Count)
	}
}

func TestSyncApplicationAllowPolicyReconcilesSignedBinaryWhenElevated(t *testing.T) {
	if !winapi.IsProcessElevated() {
		t.Skip("firewall mutation requires an elevated test process")
	}
	systemRoot := os.Getenv("SystemRoot")
	path := filepath.Join(systemRoot, "System32", "notepad.exe")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("signed system binary unavailable: %v", err)
	}
	engine := &Engine{root: t.TempDir()}
	store := newApplicationAllowStore(engine.root)
	ctx := context.Background()
	existing, err := engine.firewallEngine().ProgramRules(ctx, applicationAllowGroupName)
	if err != nil {
		t.Fatalf("native firewall read failed: %v", err)
	}
	if len(existing) != 0 {
		t.Skipf("host already owns %d application-allow firewall rules", len(existing))
	}
	defer func() {
		if err := store.write(ctx, nil); err != nil {
			t.Errorf("cleanup store: %v", err)
		}
		if _, err := engine.syncApplicationAllowPolicy(ctx); err != nil {
			t.Errorf("cleanup rule reconciliation: %v", err)
		}
	}()
	entry := applicationAllowTestEntry(path, sha256OfTestFile(t, path))
	if err := store.write(ctx, []ApplicationAllow{entry}); err != nil {
		t.Fatalf("write store: %v", err)
	}
	first, err := engine.syncApplicationAllowPolicy(ctx)
	if err != nil {
		t.Fatalf("first sync failed: %v", err)
	}
	if first.Count != 1 {
		t.Fatalf("first sync count = %d", first.Count)
	}
	rules, err := engine.firewallEngine().ProgramRules(ctx, applicationAllowGroupName)
	if err != nil {
		t.Fatalf("rule read-back failed: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("owned rule count = %d, want 1", len(rules))
	}
	if _, err := engine.syncApplicationAllowPolicy(ctx); err != nil {
		t.Fatalf("second sync failed: %v", err)
	}
	rules, err = engine.firewallEngine().ProgramRules(ctx, applicationAllowGroupName)
	if err != nil {
		t.Fatalf("second rule read-back failed: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("idempotent sync created duplicates: %d rules", len(rules))
	}
}
