// STATUS: DIAMANT VGT SUPREME
package threatintel

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	platformatomic "github.com/visiongaiatechnology/gedefense/windows/internal/platform/atomic"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/evidence/secretfs"
	"github.com/visiongaiatechnology/gedefense/windows/internal/pqc"
)

// Signed feed authority (DP-FIND-002)
//
// The upstream feeds are TXT/NDJSON documents without a cryptographic
// signature. GeDefense therefore verifies a detached, Ed25519-signed authority
// document that binds, for every feed:
//
//   - the canonical indicator-list digest (the same digest stored as
//     sourceSnapshot.GenerationSHA256),
//   - the catalog authority (BLOCK/CORRELATE_ONLY/ANNOTATE_ONLY),
//   - a monotonically increasing sequence number (anti-rollback),
//   - a hard validity window (validUntilUtc).
//
// Provisioning requirement (exact, no signing key is shipped in this repo):
//
//  1. The release/operations pipeline generates an Ed25519 key pair externally.
//     Only the public key is provisioned on the host.
//  2. The public key ring is written to
//     %ProgramData%\VGT\GeDefense\mhx\intelligence\keys\feed-authority.pubkeys.json
//     with schema {"schemaVersion":1,"keys":[{"keyId":"...","publicKeyBase64":"..."}]}.
//     The file is not secret, but it is a trust anchor: it must be written only
//     by the installer/administrator, never by the service's feed loop.
//  3. For every published generation the pipeline writes a signed document to
//     %ProgramData%\VGT\GeDefense\mhx\intelligence\feed-authority.json with the
//     schema below. The signature covers the canonical message defined by
//     feedAuthorityDocumentMessage (feeds sorted by feedKey, RFC3339Nano times).
//  4. When the public key ring exists, every fetched feed and every cached
//     generation MUST carry a valid attestation. Missing/invalid/expired/
//     rolled-back attestations are rejected fail-closed. FIND-WIN-015: without a
//     verified key ring no unsigned feed may become an enforcement/blocking
//     basis. The manager reports FeedAuthenticity=UNVERIFIED and
//     FeedEnforcement=DISABLED_UNAUTHORIZED; the data stays available for display
//     and audit as ANNOTATE_ONLY. The hard TTL still expires every generation.
const (
	feedAuthoritySchemaVersion      = 1
	feedAuthorityDocFileName        = "feed-authority.json"
	feedAuthorityKeyringFileName    = "feed-authority.pubkeys.json"
	feedAuthorityStateFileName      = "feed-authority.state.json"
	feedAuthorityKeyringSchema      = 1
	maximumFeedAuthorityDocBytes    = 256 << 10
	maximumFeedAuthorityKeyring     = 64 << 10
	maximumFeedAuthorityValidity    = 30 * 24 * time.Hour
	feedAuthorityFutureTolerance    = 5 * time.Minute
	feedAuthenticityUnverified      = "UNVERIFIED"
	feedAuthenticityEnforced        = "ENFORCED"
	feedAuthenticityFailed          = "FAILED"
	feedEnforcementVerified         = "VERIFIED_AUTHORITY"
	feedEnforcementDisabled         = "DISABLED_UNAUTHORIZED"
	feedAuthorityStateSchemaVersion = 1
	hostFeedAuthorityKeyFileName    = "feed-authority-host.key"
	hostFeedAuthorityKeyID          = "vgt-host-sovereign-v1"
)

// FeedAuthorityAttestation binds one feed generation to a signed document.
type FeedAuthorityAttestation struct {
	FeedKey       string    `json:"feedKey"`
	Sequence      uint64    `json:"sequence"`
	ContentSHA256 string    `json:"contentSha256"`
	Action        Action    `json:"action"`
	ValidUntilUTC time.Time `json:"validUntilUtc"`
}

type feedAuthorityDocument struct {
	SchemaVersion    int                        `json:"schemaVersion"`
	Sequence         uint64                     `json:"sequence"`
	KeyID            string                     `json:"keyId"`
	GeneratedUTC     time.Time                  `json:"generatedUtc"`
	Feeds            []FeedAuthorityAttestation `json:"feeds"`
	SignatureMLDSA87 string                     `json:"signatureMLDSA87"`
}

type feedAuthorityMessage struct {
	SchemaVersion int                        `json:"schemaVersion"`
	Sequence      uint64                     `json:"sequence"`
	KeyID         string                     `json:"keyId"`
	GeneratedUTC  string                     `json:"generatedUtc"`
	Feeds         []FeedAuthorityAttestation `json:"feeds"`
}

type feedAuthorityKeyring struct {
	SchemaVersion int                `json:"schemaVersion"`
	Keys          []feedAuthorityKey `json:"keys"`
}

type feedAuthorityKey struct {
	KeyID           string `json:"keyId"`
	PublicKeyBase64 string `json:"publicKeyBase64"`
}

type feedAuthorityState struct {
	SchemaVersion    int       `json:"schemaVersion"`
	LastSequence     uint64    `json:"lastSequence"`
	LastGeneratedUTC time.Time `json:"lastGeneratedUtc"`
}

func feedAuthorityDocPath(root string) string {
	return filepath.Join(root, feedAuthorityDocFileName)
}

func feedAuthorityKeyringPath(root string) string {
	return filepath.Join(root, "keys", feedAuthorityKeyringFileName)
}

func feedAuthorityStatePath(root string) string {
	return filepath.Join(root, feedAuthorityStateFileName)
}

func hostFeedAuthorityKeyPath(root string) string {
	return filepath.Join(root, "keys", hostFeedAuthorityKeyFileName)
}

// EnsureHostFeedAuthority provisions the sovereign host Ed25519 feed-authority
// seed under keys/feed-authority-host.key (protected by secretfs with a
// SYSTEM/Administrators-only DACL) and writes keys/feed-authority.pubkeys.json
// when no external trust-anchor key ring has been provisioned yet. If an
// administrator has provisioned an external key ring, that external anchor takes
// precedence and is never overwritten.
func EnsureHostFeedAuthority(root string) error {
	if !filepath.IsAbs(root) {
		return errors.New("threat intelligence root must be absolute")
	}
	privateKey, publicKey, _, err := secretfs.LoadOrCreateMLDSA87(hostFeedAuthorityKeyPath(root))
	if err != nil {
		return fmt.Errorf("host feed authority seed: %w", err)
	}
	defer privateKey.Zeroize()
	keyringPath := feedAuthorityKeyringPath(root)
	_, statErr := os.Lstat(keyringPath)
	migrated := false
	if statErr == nil {
		legacy, legacyErr := isLegacyHostEd25519Keyring(keyringPath)
		if legacyErr != nil || !legacy {
			// External, multi-key, invalid, or already-ML-DSA-87 keyrings are
			// never overwritten (fail-closed trust-anchor protection).
			return nil
		}
		if backupErr := backupLegacyFile(keyringPath, keyringPath+".ed25519-bak", false); backupErr != nil {
			return fmt.Errorf("backup legacy host feed authority keyring: %w", backupErr)
		}
		migrated = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("host feed authority keyring stat: %w", statErr)
	}
	if migrated {
		docPath := feedAuthorityDocPath(root)
		if isLegacyEd25519AuthorityDoc(docPath) {
			if backupErr := backupLegacyFile(docPath, docPath+".ed25519-bak", true); backupErr != nil {
				return fmt.Errorf("backup legacy feed authority document: %w", backupErr)
			}
		}
	}
	keyring := feedAuthorityKeyring{
		SchemaVersion: feedAuthorityKeyringSchema,
		Keys: []feedAuthorityKey{{
			KeyID:           hostFeedAuthorityKeyID,
			PublicKeyBase64: base64.RawStdEncoding.EncodeToString(publicKey.Encode()),
		}},
	}
	raw, marshalErr := json.Marshal(keyring)
	if marshalErr != nil {
		return marshalErr
	}
	if writeErr := platformatomic.WriteFile(keyringPath, ".vgt-ti-*.tmp", append(raw, '\n')); writeErr != nil {
		return fmt.Errorf("host feed authority keyring: %w", writeErr)
	}
	return nil
}

const legacyEd25519PublicKeySize = 32

func isLegacyHostEd25519Keyring(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > maximumFeedAuthorityKeyring {
		return false, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var keyring feedAuthorityKeyring
	if err := decoder.Decode(&keyring); err != nil {
		return false, nil
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return false, nil
	}
	if keyring.SchemaVersion != feedAuthorityKeyringSchema || len(keyring.Keys) != 1 {
		return false, nil
	}
	only := keyring.Keys[0]
	if only.KeyID != hostFeedAuthorityKeyID {
		return false, nil
	}
	pub, err := base64.RawStdEncoding.DecodeString(strings.TrimSpace(only.PublicKeyBase64))
	if err != nil {
		pub, err = base64.StdEncoding.DecodeString(strings.TrimSpace(only.PublicKeyBase64))
	}
	if err != nil || len(pub) != legacyEd25519PublicKeySize {
		return false, nil
	}
	return true, nil
}

func isLegacyEd25519AuthorityDoc(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > maximumFeedAuthorityDocBytes {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var doc struct {
		SchemaVersion    int    `json:"schemaVersion"`
		KeyID            string `json:"keyId"`
		SignatureEd25519 string `json:"signatureEd25519"`
		SignatureMLDSA87 string `json:"signatureMLDSA87"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false
	}
	return doc.SchemaVersion == feedAuthoritySchemaVersion &&
		doc.KeyID == hostFeedAuthorityKeyID &&
		doc.SignatureEd25519 != "" &&
		doc.SignatureMLDSA87 == ""
}

func backupLegacyFile(src, dst string, removeSource bool) error {
	raw, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if _, statErr := os.Lstat(dst); errors.Is(statErr, os.ErrNotExist) {
		if err := platformatomic.WriteFile(dst, ".vgt-ti-bak-*.tmp", raw); err != nil {
			return err
		}
	}
	if removeSource {
		if err := os.Remove(src); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func loadHostFeedAuthorityKey(root string, pinnedKeys map[string]*pqc.PublicKey) *pqc.PrivateKey {
	pinnedPublic, ok := pinnedKeys[hostFeedAuthorityKeyID]
	if !ok || pinnedPublic == nil {
		return nil
	}
	path := hostFeedAuthorityKeyPath(root)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > 1024 {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	seed, decodeErr := base64.RawStdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if decodeErr != nil || len(seed) != pqc.MLDSA87SeedSize {
		return nil
	}
	defer clear(seed)
	privateKey, err := pqc.DecodePrivateKey(seed)
	if err != nil {
		return nil
	}
	publicKey, err := privateKey.PublicKey()
	if err != nil {
		privateKey.Zeroize()
		return nil
	}
	if !bytes.Equal(publicKey.Encode(), pinnedPublic.Encode()) {
		privateKey.Zeroize()
		return nil
	}
	return privateKey
}

// loadFeedAuthorityKeyring loads the pinned Ed25519 public keys. configured is
// true whenever the trust-anchor file exists, even if it is invalid: a present
// but broken anchor must fail closed instead of silently disabling verification.
func loadFeedAuthorityKeyring(root string) (keys map[string]*pqc.PublicKey, configured bool, err error) {
	path := feedAuthorityKeyringPath(root)
	info, statErr := os.Lstat(path)
	if errors.Is(statErr, os.ErrNotExist) {
		return nil, false, nil
	}
	if statErr != nil {
		return nil, true, statErr
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, true, errors.New("feed authority keyring must be a regular non-reparse file")
	}
	if info.Size() <= 0 || info.Size() > maximumFeedAuthorityKeyring {
		return nil, true, errors.New("feed authority keyring size rejected")
	}
	raw, readErr := os.ReadFile(path)
	if readErr != nil {
		return nil, true, readErr
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var keyring feedAuthorityKeyring
	if decodeErr := decoder.Decode(&keyring); decodeErr != nil {
		return nil, true, errors.New("feed authority keyring JSON rejected")
	}
	if trailingErr := decoder.Decode(&struct{}{}); !errors.Is(trailingErr, io.EOF) {
		return nil, true, errors.New("feed authority keyring trailing data rejected")
	}
	if keyring.SchemaVersion != feedAuthorityKeyringSchema || len(keyring.Keys) == 0 || len(keyring.Keys) > 8 {
		return nil, true, errors.New("feed authority keyring metadata rejected")
	}
	keys = make(map[string]*pqc.PublicKey, len(keyring.Keys))
	for _, key := range keyring.Keys {
		if key.KeyID == "" || len(key.KeyID) > 32 || strings.ContainsAny(key.KeyID, "\r\n\x00") {
			return nil, true, errors.New("feed authority key identifier rejected")
		}
		publicKey, decodeErr := base64.RawStdEncoding.DecodeString(strings.TrimSpace(key.PublicKeyBase64))
		if decodeErr != nil {
			publicKey, decodeErr = base64.StdEncoding.DecodeString(strings.TrimSpace(key.PublicKeyBase64))
		}
		if decodeErr != nil || len(publicKey) != pqc.MLDSA87PublicKeySize {
			return nil, true, errors.New("feed authority public key rejected")
		}
		decodedPub, pubErr := pqc.DecodePublicKey(publicKey)
		if pubErr != nil {
			return nil, true, errors.New("feed authority public key rejected")
		}
		if _, duplicate := keys[key.KeyID]; duplicate {
			return nil, true, errors.New("feed authority public key duplicated")
		}
		keys[key.KeyID] = decodedPub
	}
	return keys, true, nil
}

// authorityEnforcementAvailable reports whether a verified signed-authority key
// ring is in force. Enforcement/blocking from feed data is only permitted when
// this is true; a missing, empty or broken trust anchor yields UNVERIFIED
// annotation-only operation (FIND-WIN-015).
func (m *Manager) authorityEnforcementAvailable() bool {
	if m == nil {
		return false
	}
	m.authorityMu.RLock()
	defer m.authorityMu.RUnlock()
	return m.authorityConfigured && m.authorityError == "" && len(m.authorityKeys) > 0
}

// authorityStatus projects the trust-anchor state for Status/audit consumers.
// It never infers enforcement from data freshness or from a previous generation.
func (m *Manager) authorityStatus() (authenticity string, enforcement string, errorText string, keys int, sequence uint64) {
	if m == nil {
		return feedAuthenticityUnverified, feedEnforcementDisabled, "threat intelligence manager unavailable", 0, 0
	}
	m.authorityMu.RLock()
	defer m.authorityMu.RUnlock()
	keys = len(m.authorityKeys)
	sequence = m.authorityState.LastSequence
	errorText = m.authorityError
	switch {
	case m.authorityConfigured && m.authorityError != "":
		return feedAuthenticityFailed, feedEnforcementDisabled, errorText, keys, sequence
	case m.authorityConfigured && len(m.authorityKeys) > 0:
		return feedAuthenticityEnforced, feedEnforcementVerified, "", keys, sequence
	default:
		return feedAuthenticityUnverified, feedEnforcementDisabled,
			"feed authority unavailable: unsigned feed generations are annotation-only and cannot become a blocking enforcement basis", keys, sequence
	}
}

// loadFeedAuthority loads the pinned trust anchor and the anti-rollback state.
func (m *Manager) loadFeedAuthority() {
	keys, configured, err := loadFeedAuthorityKeyring(m.root)
	m.authorityMu.Lock()
	defer m.authorityMu.Unlock()
	m.authorityKeys = keys
	m.authorityConfigured = configured
	m.hostAuthorityKey = nil
	if err != nil {
		m.authorityError = "feed authenticity trust anchor rejected: " + err.Error()
	} else {
		m.authorityError = ""
	}
	if !configured {
		m.authorityState = feedAuthorityState{}
		return
	}
	if err == nil {
		m.hostAuthorityKey = loadHostFeedAuthorityKey(m.root, keys)
	}
	if state, stateErr := loadFeedAuthorityState(m.root); stateErr == nil {
		m.authorityState = state
	}
}

func (m *Manager) hostAuthorityActive() bool {
	if m == nil {
		return false
	}
	m.authorityMu.RLock()
	defer m.authorityMu.RUnlock()
	return m.authorityConfigured && m.authorityError == "" && m.hostAuthorityKey != nil
}

// signAndPersistHostAuthority issues a monotonic Ed25519-signed authority
// document when the local sovereign host authority key is active in the pinned
// key ring. External key rings never match hostFeedAuthorityKeyID, so this path
// is inactive whenever an external authority is pinned.
func (m *Manager) signAndPersistHostAuthority(generatedUTC time.Time, snapshots map[string]sourceSnapshot) (*feedAuthorityDocument, error) {
	m.authorityMu.RLock()
	active := m.authorityConfigured && m.authorityError == "" && m.hostAuthorityKey != nil
	privateKey := m.hostAuthorityKey
	state := m.authorityState
	m.authorityMu.RUnlock()
	if !active {
		return nil, errors.New("host feed authority is not active")
	}
	if len(snapshots) == 0 {
		return nil, errors.New("no validated feed snapshots to attest")
	}
	nextSeq := state.LastSequence + 1
	if nextSeq == 0 {
		nextSeq = 1
	}
	if existingDoc, err := loadFeedAuthorityDocument(m.root); err == nil && existingDoc != nil {
		if existingDoc.Sequence >= nextSeq {
			nextSeq = existingDoc.Sequence + 1
		}
		if existingDoc.GeneratedUTC.After(state.LastGeneratedUTC) {
			state.LastGeneratedUTC = existingDoc.GeneratedUTC
		}
	}
	now := m.effectiveNowUTC()
	docGenerated := generatedUTC.UTC()
	if docGenerated.IsZero() || docGenerated.After(now) {
		docGenerated = now
	}
	if !state.LastGeneratedUTC.IsZero() && docGenerated.Before(state.LastGeneratedUTC) {
		docGenerated = state.LastGeneratedUTC
	}
	validityWindow := m.maxFeedAge()
	if validityWindow <= 0 || validityWindow > maximumFeedAuthorityValidity {
		validityWindow = 24 * time.Hour
	}
	attestations := make([]FeedAuthorityAttestation, 0, len(snapshots))
	for _, source := range catalog {
		snapshot, exists := snapshots[source.Key]
		if !exists || len(snapshot.Indicators) == 0 {
			continue
		}
		canonical := append([]string(nil), snapshot.Indicators...)
		sort.Strings(canonical)
		validUntil := docGenerated.Add(validityWindow)
		if !snapshot.GeneratedUTC.IsZero() {
			if candidateUntil := snapshot.GeneratedUTC.UTC().Add(validityWindow); candidateUntil.After(now) && candidateUntil.Sub(docGenerated) <= maximumFeedAuthorityValidity {
				validUntil = candidateUntil
			}
		}
		attestSeq := nextSeq
		if snapshot.Authority != nil {
			if prevAtt, ok := authorityAttestationFor(snapshot.Authority, source.Key); ok && prevAtt.Sequence >= attestSeq {
				attestSeq = prevAtt.Sequence + 1
			}
		}
		attestations = append(attestations, FeedAuthorityAttestation{
			FeedKey:       source.Key,
			Sequence:      attestSeq,
			ContentSHA256: digestIndicators(source.Key, source.Action, canonical),
			Action:        source.Action,
			ValidUntilUTC: validUntil.UTC(),
		})
	}
	if len(attestations) == 0 {
		return nil, errors.New("no valid feed attestations could be constructed")
	}
	sort.Slice(attestations, func(left, right int) bool { return attestations[left].FeedKey < attestations[right].FeedKey })
	document := feedAuthorityDocument{
		SchemaVersion: feedAuthoritySchemaVersion,
		Sequence:      nextSeq,
		KeyID:         hostFeedAuthorityKeyID,
		GeneratedUTC:  docGenerated,
		Feeds:         attestations,
	}
	signature, err := pqc.Sign(privateKey, "VGT-FEED-AUTHORITY-V1\n", feedAuthorityDocumentMessage(document))
	if err != nil {
		return nil, err
	}
	document.SignatureMLDSA87 = hex.EncodeToString(signature)
	raw, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	if err := platformatomic.WriteFile(feedAuthorityDocPath(m.root), ".vgt-ti-*.tmp", append(raw, '\n')); err != nil {
		return nil, err
	}
	return &document, nil
}

func loadFeedAuthorityState(root string) (feedAuthorityState, error) {
	raw, err := os.ReadFile(feedAuthorityStatePath(root))
	if errors.Is(err, os.ErrNotExist) {
		return feedAuthorityState{}, nil
	}
	if err != nil {
		return feedAuthorityState{}, err
	}
	if len(raw) == 0 || len(raw) > 8<<10 {
		return feedAuthorityState{}, errors.New("feed authority state size rejected")
	}
	var state feedAuthorityState
	if err := json.Unmarshal(raw, &state); err != nil || state.SchemaVersion != feedAuthorityStateSchemaVersion {
		return feedAuthorityState{}, errors.New("feed authority state rejected")
	}
	return state, nil
}

func (m *Manager) persistFeedAuthorityState(state feedAuthorityState) error {
	state.SchemaVersion = feedAuthorityStateSchemaVersion
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return platformatomic.WriteFile(feedAuthorityStatePath(m.root), ".vgt-ti-*.tmp", append(raw, '\n'))
}

func feedAuthorityDocumentMessage(document feedAuthorityDocument) []byte {
	feeds := append([]FeedAuthorityAttestation(nil), document.Feeds...)
	sort.Slice(feeds, func(left, right int) bool { return feeds[left].FeedKey < feeds[right].FeedKey })
	message := feedAuthorityMessage{
		SchemaVersion: document.SchemaVersion,
		Sequence:      document.Sequence,
		KeyID:         document.KeyID,
		GeneratedUTC:  document.GeneratedUTC.UTC().Format(time.RFC3339Nano),
		Feeds:         feeds,
	}
	raw, _ := json.Marshal(message)
	return raw
}

// verifyFeedAuthorityDocument verifies the detached Ed25519 signature against
// the supplied pinned public keys. keys MUST be a snapshot obtained under
// authorityMu (loadFeedAuthority replaces the map under a write lock and never
// mutates a published map); the verification itself therefore never touches
// Manager state and cannot race with a key-ring reload.
func (m *Manager) verifyFeedAuthorityDocument(document *feedAuthorityDocument, keys map[string]*pqc.PublicKey) error {
	if document == nil {
		return errors.New("signed feed authority document is missing")
	}
	if document.SchemaVersion != feedAuthoritySchemaVersion || document.Sequence == 0 ||
		len(document.Feeds) == 0 || len(document.Feeds) > len(catalog) ||
		document.GeneratedUTC.IsZero() || len(document.SignatureMLDSA87) != pqc.MLDSA87SignatureSize*2 {
		return errors.New("signed feed authority document metadata rejected")
	}
	signature, err := hex.DecodeString(document.SignatureMLDSA87)
	if err != nil || len(signature) != pqc.MLDSA87SignatureSize {
		return errors.New("signed feed authority signature encoding rejected")
	}
	for _, key := range keys {
		if pqc.Verify(key, "VGT-FEED-AUTHORITY-V1\n", feedAuthorityDocumentMessage(*document), signature) == nil {
			return nil
		}
	}
	return errors.New("signed feed authority signature invalid")
}

// verifyFetchedAuthority enforces verified-before-apply for a fetched feed. It
// returns the signed authority document to persist with the snapshot. Without a
// provisioned key ring it returns (nil, nil): the caller then records the
// generation as unverified and the hard TTL still bounds its lifetime.
func (m *Manager) verifyFetchedAuthority(source Source, indicators []string, previous *sourceSnapshot) (*feedAuthorityDocument, error) {
	m.authorityMu.RLock()
	configured := m.authorityConfigured
	authorityErr := m.authorityError
	keys := m.authorityKeys
	state := m.authorityState
	m.authorityMu.RUnlock()
	if !configured {
		return nil, nil
	}
	if authorityErr != "" {
		return nil, errors.New(authorityErr)
	}
	document, err := loadFeedAuthorityDocument(m.root)
	if err != nil {
		return nil, err
	}
	if err := m.verifyFeedAuthorityDocument(document, keys); err != nil {
		return nil, err
	}
	if document.Sequence < state.LastSequence {
		return nil, errors.New("signed feed authority rollback rejected")
	}
	if !state.LastGeneratedUTC.IsZero() && document.GeneratedUTC.Add(feedClockTolerance).Before(state.LastGeneratedUTC) {
		return nil, errors.New("signed feed authority generation rollback rejected")
	}
	now := m.effectiveNowUTC()
	if document.GeneratedUTC.After(now.Add(feedAuthorityFutureTolerance)) {
		return nil, errors.New("signed feed authority is issued in the future")
	}
	attestation, err := matchFeedAuthorityAttestation(document, source, indicators, now)
	if err != nil {
		return nil, err
	}
	if previous != nil && previous.Authority != nil {
		if previousAttestation, ok := authorityAttestationFor(previous.Authority, source.Key); ok {
			if attestation.Sequence < previousAttestation.Sequence {
				return nil, errors.New("signed feed authority attestation rollback rejected")
			}
		}
	}
	return document, nil
}

func loadFeedAuthorityDocument(root string) (*feedAuthorityDocument, error) {
	path := feedAuthorityDocPath(root)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("signed feed authority document is not provisioned")
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("signed feed authority document must be a regular non-reparse file")
	}
	if info.Size() <= 0 || info.Size() > maximumFeedAuthorityDocBytes {
		return nil, errors.New("signed feed authority document size rejected")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var document feedAuthorityDocument
	if err := decoder.Decode(&document); err != nil {
		return nil, errors.New("signed feed authority document JSON rejected")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("signed feed authority document trailing data rejected")
	}
	seen := make(map[string]struct{}, len(document.Feeds))
	for _, attestation := range document.Feeds {
		if attestation.FeedKey == "" || len(attestation.FeedKey) > MaximumFeedIDBytes {
			return nil, errors.New("signed feed authority attestation feed rejected")
		}
		if _, duplicate := seen[attestation.FeedKey]; duplicate {
			return nil, errors.New("signed feed authority attestation duplicated")
		}
		seen[attestation.FeedKey] = struct{}{}
		if !validFeedAction(attestation.Action) || len(attestation.ContentSHA256) != 64 || attestation.ValidUntilUTC.IsZero() {
			return nil, errors.New("signed feed authority attestation metadata rejected")
		}
	}
	return &document, nil
}

func matchFeedAuthorityAttestation(document *feedAuthorityDocument, source Source, indicators []string, now time.Time) (FeedAuthorityAttestation, error) {
	attestation, ok := authorityAttestationFor(document, source.Key)
	if !ok {
		return FeedAuthorityAttestation{}, fmt.Errorf("signed feed authority has no attestation for %s", source.Key)
	}
	if attestation.Action != source.Action {
		return FeedAuthorityAttestation{}, errors.New("signed feed authority action does not match the catalog authority")
	}
	if attestation.Sequence == 0 {
		return FeedAuthorityAttestation{}, errors.New("signed feed authority attestation sequence rejected")
	}
	if attestation.ValidUntilUTC.Sub(document.GeneratedUTC) > maximumFeedAuthorityValidity {
		return FeedAuthorityAttestation{}, errors.New("signed feed authority validity window exceeds the maximum")
	}
	if document.GeneratedUTC.After(now.Add(feedAuthorityFutureTolerance)) {
		return FeedAuthorityAttestation{}, errors.New("signed feed authority generation is issued in the future")
	}
	if now.After(attestation.ValidUntilUTC) {
		return FeedAuthorityAttestation{}, errors.New("signed feed authority attestation has expired")
	}
	digest := digestIndicators(source.Key, source.Action, indicators)
	if !strings.EqualFold(digest, attestation.ContentSHA256) {
		return FeedAuthorityAttestation{}, errors.New("signed feed authority content digest mismatch")
	}
	return attestation, nil
}

func authorityAttestationFor(document *feedAuthorityDocument, feedKey string) (FeedAuthorityAttestation, bool) {
	if document == nil {
		return FeedAuthorityAttestation{}, false
	}
	for _, attestation := range document.Feeds {
		if attestation.FeedKey == feedKey {
			return attestation, true
		}
	}
	return FeedAuthorityAttestation{}, false
}

// verifyCachedAuthority re-verifies a cached generation against the pinned key
// ring, its embedded signed authority document and the hard validity window.
func (m *Manager) verifyCachedAuthority(snapshot *sourceSnapshot) error {
	m.authorityMu.RLock()
	configured := m.authorityConfigured
	authorityErr := m.authorityError
	state := m.authorityState
	keys := m.authorityKeys
	m.authorityMu.RUnlock()
	if !configured {
		return nil
	}
	if authorityErr != "" {
		return errors.New(authorityErr)
	}
	if snapshot.Authority == nil {
		return errors.New("cached feed generation has no signed authority attestation")
	}
	if snapshot.Authority.SchemaVersion != feedAuthoritySchemaVersion || snapshot.Authority.Sequence < state.LastSequence {
		return errors.New("cached feed authority sequence rejected")
	}
	if err := m.verifyFeedAuthorityDocument(snapshot.Authority, keys); err != nil {
		return err
	}
	attestation, err := matchFeedAuthorityAttestation(snapshot.Authority, Source{Key: snapshot.Key, Action: snapshot.Action}, snapshot.Indicators, m.effectiveNowUTC())
	if err != nil {
		return err
	}
	if attestation.Sequence == 0 {
		return errors.New("cached feed authority attestation sequence rejected")
	}
	return nil
}

// updateFeedAuthorityState records the accepted signed-document sequence so a
// replayed older document is rejected on the next synchronization.
func (m *Manager) updateFeedAuthorityState(document *feedAuthorityDocument) {
	if document == nil {
		return
	}
	m.authorityMu.Lock()
	defer m.authorityMu.Unlock()
	changed := false
	if document.Sequence > m.authorityState.LastSequence {
		m.authorityState.LastSequence = document.Sequence
		changed = true
	}
	if document.GeneratedUTC.After(m.authorityState.LastGeneratedUTC) {
		m.authorityState.LastGeneratedUTC = document.GeneratedUTC
		changed = true
	}
	if changed {
		_ = m.persistFeedAuthorityState(m.authorityState)
	}
}

// signatureHMACEqual is a small constant-time helper for the feed policy store.
func signatureHMACEqual(left, right string) bool {
	leftBytes, leftErr := hex.DecodeString(left)
	rightBytes, rightErr := hex.DecodeString(right)
	if leftErr != nil || rightErr != nil || len(leftBytes) != sha256.Size || len(rightBytes) != sha256.Size {
		return false
	}
	return hmac.Equal(leftBytes, rightBytes)
}

// feedPolicyMACKey is the derived key used by the feed override store.
func feedPolicyMACKey(rawKey []byte) []byte {
	derived := hmac.New(sha256.New, rawKey)
	_, _ = derived.Write([]byte("VGT-GEDEFENSE-FEED-POLICY-MAC-V1"))
	return derived.Sum(nil)
}
