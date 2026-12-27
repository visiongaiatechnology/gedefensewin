// STATUS: DIAMANT VGT SUPREME
//go:build windows

package mhx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

// Native replacement for the periodic `Set-VgtMhxApplicationAllow.ps1 -Action
// Verify` transaction. The signed PowerShell script remains the operator write
// transaction for Add/Remove, but the once-per-minute verification loop now
// reads the allow database, re-verifies every entry cryptographically and
// reconciles the owned Windows Firewall rule group through the native COM API.
// It mutates state only when the Soll/Ist comparison proves real drift.

const (
	applicationAllowGroupName         = "VGT GeDefense Sovereign Allows"
	applicationAllowStoreFile         = "application-allows.json"
	applicationAllowMaxStoreBytes     = 1 << 20
	applicationAllowMaxEntries        = 256
	applicationAllowMaxPathChars      = 1024
	applicationAllowMaxSignerChars    = 256
	applicationAllowMaxRuleChars      = 200
	applicationAllowMaxTimestampChars = 64
	applicationAllowMaxProgramBytes   = 1 << 30
	applicationAllowRulePrefix        = "VGT-SOV-ALLOW-"
	// applicationAllowFormatVersion mirrors the PowerShell database contract.
	applicationAllowFormatVersion = 1
)

// applicationAllowDocument is the on-disk schema written by both the signed
// PowerShell transaction and this native path.
type applicationAllowDocument struct {
	Version    int                             `json:"version"`
	UpdatedUTC string                          `json:"updatedUtc"`
	Entries    []applicationAllowDocumentEntry `json:"entries"`
}

type applicationAllowDocumentEntry struct {
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	Signer   string `json:"signer"`
	AddedUTC string `json:"addedUtc"`
	Rule     string `json:"rule"`
}

type applicationAllowStore struct {
	root string
	path string
}

func newApplicationAllowStore(root string) *applicationAllowStore {
	return &applicationAllowStore{root: root, path: filepath.Join(root, applicationAllowStoreFile)}
}

var (
	mhxFirewallOnce     sync.Once
	mhxFirewallInstance firewallReconciler
	// mhxFirewallOverride is a test seam: unit tests inject a deterministic
	// reconciler so the full native diff path can be proven without elevation.
	mhxFirewallOverride firewallReconciler
)

// firewallReconciler is the native firewall surface the MHX engine depends on.
// winapi.FirewallEngine is the production implementation.
type firewallReconciler interface {
	ProgramRules(context.Context, string) ([]winapi.FirewallRuleState, error)
	SyncProgramAllowRules(context.Context, string, []winapi.FirewallProgramRule) (winapi.FirewallSyncResult, error)
	Profiles(context.Context) ([]winapi.FirewallProfileSnapshot, error)
}

func mhxFirewallSingleton() firewallReconciler {
	if mhxFirewallOverride != nil {
		return mhxFirewallOverride
	}
	mhxFirewallOnce.Do(func() { mhxFirewallInstance = winapi.NewFirewallEngine() })
	return mhxFirewallInstance
}

func (e *Engine) firewallEngine() firewallReconciler {
	return mhxFirewallSingleton()
}

func (s *applicationAllowStore) quarantine() error {
	if s == nil {
		return errors.New("application allow store unavailable")
	}
	timestamp := time.Now().UTC().Format("20060102150405")
	backup := fmt.Sprintf("%s.corrupt-%s-%d", s.path, timestamp, os.Getpid())
	if renameErr := os.Rename(s.path, backup); renameErr != nil {
		if removeErr := os.Remove(s.path); removeErr != nil {
			return fmt.Errorf("quarantine rename (%v) and remove (%v) failed", renameErr, removeErr)
		}
		return renameErr
	}
	return nil
}

// read loads the bounded allow database. It returns repaired=true when a corrupt
// or structurally invalid database was quarantined or entries were dropped.
func (s *applicationAllowStore) read(ctx context.Context) (entries []ApplicationAllow, repaired bool, fileMissing bool, err error) {
	if s == nil {
		return nil, false, false, errors.New("application allow store unavailable")
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, false, false, ctx.Err()
	}
	if err := winapi.ValidateReparseFreeLocalPath(s.root); err != nil {
		return nil, false, false, fmt.Errorf("application allow root rejected: %w", err)
	}
	info, statErr := os.Lstat(s.path)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil, false, true, nil
		}
		return nil, false, false, statErr
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, false, false, errors.New("application allow database boundary validation failed")
	}
	if info.Size() <= 0 || info.Size() > applicationAllowMaxStoreBytes {
		if quarantineErr := s.quarantine(); quarantineErr != nil {
			return nil, false, false, quarantineErr
		}
		return nil, true, false, nil
	}
	raw, readErr := readBoundedApplicationAllowFile(s.path)
	if readErr != nil {
		return nil, false, false, readErr
	}
	if len(raw) == 0 || len(raw) > applicationAllowMaxStoreBytes {
		if quarantineErr := s.quarantine(); quarantineErr != nil {
			return nil, false, false, quarantineErr
		}
		return nil, true, false, nil
	}
	if strings.IndexByte(string(raw), 0) >= 0 {
		if quarantineErr := s.quarantine(); quarantineErr != nil {
			return nil, false, false, quarantineErr
		}
		return nil, true, false, nil
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	var document applicationAllowDocument
	if unmarshalErr := json.Unmarshal(raw, &document); unmarshalErr != nil {
		if quarantineErr := s.quarantine(); quarantineErr != nil {
			return nil, false, false, quarantineErr
		}
		return nil, true, false, nil
	}
	if document.Version != 0 && document.Version != applicationAllowFormatVersion {
		return nil, false, false, fmt.Errorf("application allow database version %d rejected", document.Version)
	}
	if len(document.Entries) > applicationAllowMaxEntries {
		return nil, false, false, errors.New("application allow database entry bound exceeded")
	}
	entries = make([]ApplicationAllow, 0, len(document.Entries))
	for _, stored := range document.Entries {
		entry, normalizeErr := normalizeStoredAllowEntry(stored)
		if normalizeErr != nil {
			repaired = true
			continue
		}
		entries = append(entries, entry)
	}
	if len(entries) != len(document.Entries) {
		repaired = true
	}
	return entries, repaired, false, nil
}

func normalizeStoredAllowEntry(stored applicationAllowDocumentEntry) (ApplicationAllow, error) {
	path := strings.TrimSpace(stored.Path)
	signature := strings.ToLower(strings.TrimSpace(stored.SHA256))
	signer := strings.TrimSpace(stored.Signer)
	addedUTC := strings.TrimSpace(stored.AddedUTC)
	rule := strings.TrimSpace(stored.Rule)
	if path == "" || !filepath.IsAbs(path) || len(path) > applicationAllowMaxPathChars {
		return ApplicationAllow{}, errors.New("application allow path rejected")
	}
	if strings.ContainsAny(path, "\x00\r\n") || !strings.EqualFold(filepath.Ext(path), ".exe") {
		return ApplicationAllow{}, errors.New("application allow path rejected")
	}
	if len(signature) != 64 {
		return ApplicationAllow{}, errors.New("application allow hash rejected")
	}
	if _, decodeErr := hex.DecodeString(signature); decodeErr != nil {
		return ApplicationAllow{}, errors.New("application allow hash rejected")
	}
	if signer == "" || len(signer) > applicationAllowMaxSignerChars || strings.ContainsAny(signer, "\x00\r\n") {
		return ApplicationAllow{}, errors.New("application allow signer rejected")
	}
	if len(addedUTC) > applicationAllowMaxTimestampChars {
		return ApplicationAllow{}, errors.New("application allow timestamp rejected")
	}
	if rule == "" || len(rule) > applicationAllowMaxRuleChars || strings.ContainsAny(rule, "\x00\r\n") {
		return ApplicationAllow{}, errors.New("application allow rule name rejected")
	}
	return ApplicationAllow{
		Path:     path,
		SHA256:   signature,
		Signer:   signer,
		AddedUTC: addedUTC,
		Rule:     rule,
	}, nil
}

func (s *applicationAllowStore) write(ctx context.Context, entries []ApplicationAllow) (err error) {
	if s == nil {
		return errors.New("application allow store unavailable")
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if len(entries) > applicationAllowMaxEntries {
		return errors.New("application allow store entry bound exceeded")
	}
	document := applicationAllowDocument{
		Version:    applicationAllowFormatVersion,
		UpdatedUTC: time.Now().UTC().Format(time.RFC3339Nano),
		Entries:    make([]applicationAllowDocumentEntry, 0, len(entries)),
	}
	for _, entry := range entries {
		document.Entries = append(document.Entries, applicationAllowDocumentEntry{
			Path:     entry.Path,
			SHA256:   strings.ToLower(entry.SHA256),
			Signer:   entry.Signer,
			AddedUTC: entry.AddedUTC,
			Rule:     entry.Rule,
		})
	}
	payload, marshalErr := json.Marshal(document)
	if marshalErr != nil {
		return marshalErr
	}
	payload = append(payload, '\n')
	if len(payload) > applicationAllowMaxStoreBytes {
		return errors.New("application allow store payload bound exceeded")
	}
	if mkdirErr := os.MkdirAll(s.root, 0o700); mkdirErr != nil {
		return mkdirErr
	}
	temporary := fmt.Sprintf("%s.%d.tmp", s.path, os.Getpid())
	if writeErr := os.WriteFile(temporary, payload, 0o600); writeErr != nil {
		_ = os.Remove(temporary)
		return writeErr
	}
	defer func() {
		if err != nil {
			_ = os.Remove(temporary)
		}
	}()
	if replaceErr := winapi.MoveFileReplace(temporary, s.path); replaceErr != nil {
		return replaceErr
	}
	return nil
}

// readBoundedApplicationAllowFile closes the read handle before returning so a
// corrupt database can be quarantined afterwards on Windows (an open handle
// without FILE_SHARE_DELETE blocks the rename).
func readBoundedApplicationAllowFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(file, applicationAllowMaxStoreBytes+1))
	closeErr := file.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return raw, nil
}

// hashApplicationProgram streams the file digest with a hard size bound.
func hashApplicationProgram(file *os.File) (string, error) {
	digest := sha256.New()
	written, err := io.Copy(digest, io.LimitReader(file, applicationAllowMaxProgramBytes+1))
	if err != nil {
		return "", err
	}
	if written <= 0 || written > applicationAllowMaxProgramBytes {
		return "", errors.New("application allow program size rejected")
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

// verifyApplicationAllowEntry re-proves one persisted allow entry against the
// live file: reparse-free regular executable, size bound, matching SHA-256 and a
// trusted Authenticode/catalog signature, with a file-identity recheck to close
// the hash/signature TOCTOU window.
func verifyApplicationAllowEntry(entry ApplicationAllow) (ApplicationAllow, error) {
	normalized, err := normalizeStoredAllowEntry(applicationAllowDocumentEntry{
		Path:     entry.Path,
		SHA256:   entry.SHA256,
		Signer:   entry.Signer,
		AddedUTC: entry.AddedUTC,
		Rule:     entry.Rule,
	})
	if err != nil {
		return ApplicationAllow{}, err
	}
	cleanPath := filepath.Clean(normalized.Path)
	if err := winapi.ValidateReparseFreeLocalPath(cleanPath); err != nil {
		return ApplicationAllow{}, fmt.Errorf("application allow path rejected: %w", err)
	}
	file, metadata, openErr := winapi.OpenRegularFileNoReparse(cleanPath)
	if openErr != nil {
		return ApplicationAllow{}, fmt.Errorf("application allow file unavailable: %w", openErr)
	}
	digest, hashErr := hashApplicationProgram(file)
	closeErr := file.Close()
	if hashErr != nil {
		return ApplicationAllow{}, hashErr
	}
	if closeErr != nil {
		return ApplicationAllow{}, closeErr
	}
	if metadata.Size <= 0 || metadata.Size > applicationAllowMaxProgramBytes {
		return ApplicationAllow{}, errors.New("application allow program size rejected")
	}
	if !strings.EqualFold(digest, normalized.SHA256) {
		return ApplicationAllow{}, errors.New("application allow hash drift detected")
	}
	signature, signatureErr := winapi.VerifyCodeSignature(cleanPath)
	if signatureErr != nil || !signature.Trusted ||
		(signature.Status != winapi.CodeSigEmbedded && signature.Status != winapi.CodeSigCatalog) {
		return ApplicationAllow{}, errors.New("application allow signature rejected")
	}
	// Re-open the path after signature verification and compare the file identity
	// captured before hashing. A swapped file would change FileIndex/Size/mtime.
	reopened, reopenedMetadata, metadataErr := winapi.OpenRegularFileNoReparse(cleanPath)
	if metadataErr != nil {
		return ApplicationAllow{}, fmt.Errorf("application allow metadata recheck unavailable: %w", metadataErr)
	}
	_ = reopened.Close()
	if reopenedMetadata.VolumeSerial != metadata.VolumeSerial ||
		reopenedMetadata.FileIndex != metadata.FileIndex ||
		reopenedMetadata.Size != metadata.Size ||
		reopenedMetadata.ModifiedUnixNano != metadata.ModifiedUnixNano {
		return ApplicationAllow{}, errors.New("application allow file identity changed during verification")
	}
	normalized.Path = cleanPath
	return normalized, nil
}

// applicationAllowRuleName derives a deterministic firewall rule name from the
// verified program path so repeated reconciliations target the same rule.
func applicationAllowRuleName(program string) string {
	digest := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(program))))
	return applicationAllowRulePrefix + hex.EncodeToString(digest[:8])
}

func applicationAllowRuleDescription(entry ApplicationAllow) string {
	base := filepath.Base(entry.Path)
	if len(base) > 200 {
		base = base[:200]
	}
	return "VGT GeDefense sovereign application allow: " + base
}

// syncApplicationAllowPolicy is the periodic native verification pass. It never
// mutates when the persisted entries and the owned firewall rules already
// converge, and it repairs the database only when entries were rejected.
func (e *Engine) syncApplicationAllowPolicy(ctx context.Context) (ApplicationAllowResult, error) {
	if e == nil {
		return ApplicationAllowResult{}, errors.New("MHX application allow policy unavailable")
	}
	if ctx != nil && ctx.Err() != nil {
		return ApplicationAllowResult{}, ctx.Err()
	}
	store := newApplicationAllowStore(e.root)
	entries, repaired, fileMissing, readErr := store.read(ctx)
	if readErr != nil {
		return ApplicationAllowResult{}, fmt.Errorf("application allow database unavailable: %w", readErr)
	}
	verified := make([]ApplicationAllow, 0, len(entries))
	desired := make([]winapi.FirewallProgramRule, 0, len(entries))
	for _, entry := range entries {
		if ctx != nil && ctx.Err() != nil {
			return ApplicationAllowResult{}, ctx.Err()
		}
		valid, verifyErr := verifyApplicationAllowEntry(entry)
		if verifyErr != nil {
			continue
		}
		verified = append(verified, valid)
		desired = append(desired, winapi.FirewallProgramRule{
			Name:        applicationAllowRuleName(valid.Path),
			Description: applicationAllowRuleDescription(valid),
			Program:     valid.Path,
			Group:       applicationAllowGroupName,
		})
	}

	engine := e.firewallEngine()
	syncResult, syncErr := engine.SyncProgramAllowRules(ctx, applicationAllowGroupName, desired)
	if syncErr != nil {
		return ApplicationAllowResult{}, fmt.Errorf("application allow firewall reconciliation failed: %w", syncErr)
	}
	if syncResult.Mutated {
		if e.ledger != nil {
			if ledgerErr := e.ledger.Append(
				"mhx.sovereign",
				"application-allow-sync",
				fmt.Sprintf("added=%d removed=%d rules=%d", syncResult.Added, syncResult.Removed, syncResult.Rules),
			); ledgerErr != nil {
				return ApplicationAllowResult{}, ledgerErr
			}
		}
	}
	writeNeeded := repaired || len(verified) != len(entries) || fileMissing
	if writeNeeded {
		if writeErr := store.write(ctx, verified); writeErr != nil {
			return ApplicationAllowResult{}, fmt.Errorf("application allow database repair failed: %w", writeErr)
		}
	}
	return ApplicationAllowResult{
		TimestampUTC: time.Now().UTC().Format(time.RFC3339Nano),
		Entries:      verified,
		Count:        len(verified),
	}, nil
}

// listApplicationAllowPolicy is the native read path for the operator UI. It
// performs the same structural validation and corrupt-database quarantine as the
// verification pass but never mutates a firewall rule.
func (e *Engine) listApplicationAllowPolicy(ctx context.Context) ([]ApplicationAllow, error) {
	if e == nil {
		return nil, errors.New("MHX application allow policy unavailable")
	}
	store := newApplicationAllowStore(e.root)
	entries, _, _, readErr := store.read(ctx)
	if readErr != nil {
		return nil, readErr
	}
	return entries, nil
}
