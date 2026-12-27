// STATUS: DIAMANT VGT SUPREME
package permits

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/pqc"
)

const (
	SchemaV1        = "vgt-gedefense-permit-v1"
	SignatureDomain = "VGT-GEDEFENSE-PERMIT-V1\n"

	TrustAuthorized  = "AUTHORIZED"
	TrustTolerated   = "TOLERATED"
	TrustAnalystMode = "ANALYST_MODE"

	MaxTTLAuthorized = 30 * 24 * time.Hour
	MaxTTLTolerated  = 24 * time.Hour
	MaxTTLAnalyst    = 24 * time.Hour

	MaxPermits = 512
	MaxReviews = 256
)

var nonSuppressibleExact = map[string]struct{}{
	"XDR.CREDENTIAL_READ_BLOCKED": {},
	"XDR.SELF_TAMPER":             {},
	"XDR.BPF_ROOTKIT_HELPER":      {},
	"XDR.DRIVER_BLINDING":         {},
	"SPYWARE.LSASS":               {},
}

// Scope constrains which detections a PermitV1 covers (empty scope invalid).
type Scope struct {
	Rules        []string `json:"rules,omitempty"`
	Categories   []string `json:"categories,omitempty"`
	PathPrefixes []string `json:"path_prefixes,omitempty"`
}

// PermitV1 implements the exact Linux 6.3.0 PermitV1 contract for Windows.
type PermitV1 struct {
	Schema           string    `json:"schema"`
	PermitID         string    `json:"permit_id"`
	TrustLevel       string    `json:"trust_level"`
	SHA256           string    `json:"sha256,omitempty"`
	Path             string    `json:"path,omitempty"`
	AllowedParents   []string  `json:"allowed_parents,omitempty"`
	Scope            Scope     `json:"scope"`
	ValidFrom        time.Time `json:"valid_from"`
	ValidUntil       time.Time `json:"valid_until"`
	AutoInvalidateOn []string  `json:"auto_invalidate_on,omitempty"`
	Signer           string    `json:"signer,omitempty"`
	Signature        string    `json:"signature"`
	Reason           string    `json:"reason,omitempty"`
	Revoked          bool      `json:"revoked,omitempty"`
}

// ReviewItem captures a borderline finding for operator 1-click permit review.
type ReviewItem struct {
	ID         string    `json:"id"`
	CreatedUTC time.Time `json:"createdUtc"`
	RuleID     string    `json:"ruleId"`
	Category   string    `json:"category"`
	Path       string    `json:"path"`
	SHA256     string    `json:"sha256,omitempty"`
	Summary    string    `json:"summary"`
	Acked      bool      `json:"acked"`
}

// IsNonSuppressible reports whether ruleID belongs to mandatory non-suppressible rules.
func IsNonSuppressible(ruleID string) bool {
	u := strings.ToUpper(strings.TrimSpace(ruleID))
	if _, exact := nonSuppressibleExact[u]; exact {
		return true
	}
	return strings.HasPrefix(u, "MALWARE.") || strings.HasPrefix(u, "XDR.RANSOM_")
}

// Broker stores signed/analysts PermitV1 documents and a bounded review queue.
type Broker struct {
	mu       sync.Mutex
	path     string
	privKey  *pqc.PrivateKey
	pubKey   *pqc.PublicKey
	permits  map[string]PermitV1
	reviews  map[string]ReviewItem
	legacyOK func(path string) bool
	now      func() time.Time
}

type brokerDiskState struct {
	Version int          `json:"version"`
	Permits []PermitV1   `json:"permits"`
	Reviews []ReviewItem `json:"reviews"`
}

// Open constructs or reloads a persistent PermitV1 broker using ML-DSA-87.
func Open(storePath string, priv *pqc.PrivateKey) (*Broker, error) {
	b := &Broker{
		path:    storePath,
		permits: make(map[string]PermitV1, 32),
		reviews: make(map[string]ReviewItem, 32),
		now:     time.Now,
	}
	if priv != nil {
		pub, err := priv.PublicKey()
		if err != nil {
			return nil, err
		}
		b.privKey = priv
		b.pubKey = pub
	}
	if storePath != "" {
		if err := b.load(); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// SetLegacyAllowlistBridge connects Sentinel/Titan/StyX legacy allowlists so
// capability and containment consumers query one unified decision surface.
func (b *Broker) SetLegacyAllowlistBridge(fn func(path string) bool) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.legacyOK = fn
	b.mu.Unlock()
}

// Issue validates, bounds TTL, signs (if signing key configured, else demotes to
// ANALYST_MODE with signature="absent"), and persists a PermitV1.
func (b *Broker) Issue(p PermitV1) (PermitV1, error) {
	if b == nil {
		return PermitV1{}, errors.New("permit broker unavailable")
	}
	now := b.now().UTC()
	p.Schema = SchemaV1
	if strings.TrimSpace(p.PermitID) == "" {
		var buf [16]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return PermitV1{}, fmt.Errorf("permit id rng: %w", err)
		}
		p.PermitID = hex.EncodeToString(buf[:])
	}
	if len(p.Scope.Rules) == 0 && len(p.Scope.Categories) == 0 && len(p.Scope.PathPrefixes) == 0 {
		return PermitV1{}, errors.New("empty permit scope is rejected")
	}
	for _, r := range p.Scope.Rules {
		if IsNonSuppressible(r) {
			return PermitV1{}, fmt.Errorf("rule %q is non-suppressible", r)
		}
	}
	if p.ValidFrom.IsZero() {
		p.ValidFrom = now
	}
	maxTTL := MaxTTLAnalyst
	switch strings.ToUpper(strings.TrimSpace(p.TrustLevel)) {
	case TrustAuthorized:
		p.TrustLevel = TrustAuthorized
		maxTTL = MaxTTLAuthorized
	case TrustTolerated:
		p.TrustLevel = TrustTolerated
		maxTTL = MaxTTLTolerated
	default:
		p.TrustLevel = TrustAnalystMode
	}
	if p.ValidUntil.IsZero() || p.ValidUntil.Sub(p.ValidFrom) > maxTTL {
		p.ValidUntil = p.ValidFrom.Add(maxTTL)
	}
	if p.ValidUntil.Before(p.ValidFrom) {
		return PermitV1{}, errors.New("permit expiry precedes valid_from")
	}
	if b.privKey != nil {
		sigPayload := canonicalSigningDoc(p)
		sig, err := pqc.Sign(b.privKey, SignatureDomain, sigPayload)
		if err != nil {
			return PermitV1{}, fmt.Errorf("sign permit with ML-DSA-87: %w", err)
		}
		p.Signature = base64.RawURLEncoding.EncodeToString(sig)
		if p.Signer == "" {
			p.Signer = "vgt-gedefense-windows-local-mldsa87"
		}
	} else {
		p.TrustLevel = TrustAnalystMode
		p.Signature = "absent"
		if p.ValidUntil.Sub(p.ValidFrom) > MaxTTLAnalyst {
			p.ValidUntil = p.ValidFrom.Add(MaxTTLAnalyst)
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.permits) >= MaxPermits {
		return PermitV1{}, errors.New("permit store capacity reached")
	}
	b.permits[p.PermitID] = p
	_ = b.saveLocked()
	return p, nil
}

// Revoke removes or marks revoked a permit ID.
func (b *Broker) Revoke(permitID string) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.permits[permitID]
	if !ok {
		return false
	}
	p.Revoked = true
	b.permits[permitID] = p
	_ = b.saveLocked()
	return true
}

// Allows checks whether an active non-expired PermitV1 (with matching SHA-256 on
// binary_changed) or bridged legacy allowlist permits (ruleID, category, path).
func (b *Broker) Allows(ruleID, category, targetPath, liveSHA256 string) bool {
	if IsNonSuppressible(ruleID) {
		return false
	}
	if b == nil {
		return false
	}
	now := b.now().UTC()
	cleanPath := strings.ToLower(filepath.Clean(strings.TrimSpace(targetPath)))

	b.mu.Lock()
	legacy := b.legacyOK
	for id, p := range b.permits {
		if p.Revoked || now.Before(p.ValidFrom) || now.After(p.ValidUntil) {
			continue
		}
		if p.SHA256 != "" && liveSHA256 != "" && !strings.EqualFold(p.SHA256, liveSHA256) {
			if containsFold(p.AutoInvalidateOn, "binary_changed") {
				p.Revoked = true
				b.permits[id] = p
				_ = b.saveLocked()
			}
			continue
		}
		if b.pubKey != nil && p.Signature != "absent" {
			rawSig, err := base64.RawURLEncoding.DecodeString(p.Signature)
			if err != nil || pqc.Verify(b.pubKey, SignatureDomain, canonicalSigningDoc(p), rawSig) != nil {
				continue
			}
		}
		if matchesScope(p, ruleID, category, cleanPath) {
			b.mu.Unlock()
			return true
		}
	}
	b.mu.Unlock()

	if legacy != nil && targetPath != "" {
		return legacy(targetPath)
	}
	return false
}

// Permits returns active and revoked permits up to MaxPermits.
func (b *Broker) Permits() []PermitV1 {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]PermitV1, 0, len(b.permits))
	for _, p := range b.permits {
		out = append(out, p)
	}
	return out
}

// AddReview enqueues a bounded review item.
func (b *Broker) AddReview(item ReviewItem) {
	if b == nil || strings.TrimSpace(item.ID) == "" {
		return
	}
	if item.CreatedUTC.IsZero() {
		item.CreatedUTC = b.now().UTC()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.reviews) >= MaxReviews {
		return
	}
	b.reviews[item.ID] = item
	_ = b.saveLocked()
}

// Reviews returns current review queue items.
func (b *Broker) Reviews() []ReviewItem {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]ReviewItem, 0, len(b.reviews))
	for _, r := range b.reviews {
		out = append(out, r)
	}
	return out
}

// AckReview marks a review item acknowledged.
func (b *Broker) AckReview(id string) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	item, ok := b.reviews[id]
	if !ok {
		return false
	}
	item.Acked = true
	b.reviews[id] = item
	_ = b.saveLocked()
	return true
}

// AckReviewsBatch acknowledges multiple review items (or all unacked items when
// ackAll is true) in a single atomic disk write so bulk cleanup never exhausts
// the per-request replay guard or rate budget.
func (b *Broker) AckReviewsBatch(ids []string, ackAll bool) int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	changed := 0
	if ackAll {
		for id, item := range b.reviews {
			if !item.Acked {
				item.Acked = true
				b.reviews[id] = item
				changed++
			}
		}
	} else {
		for _, raw := range ids {
			id := strings.TrimSpace(raw)
			if id == "" {
				continue
			}
			item, ok := b.reviews[id]
			if ok && !item.Acked {
				item.Acked = true
				b.reviews[id] = item
				changed++
			}
		}
	}
	if changed > 0 {
		_ = b.saveLocked()
	}
	return changed
}

// DismissReview removes a review item.
func (b *Broker) DismissReview(id string) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.reviews[id]; !ok {
		return false
	}
	delete(b.reviews, id)
	_ = b.saveLocked()
	return true
}

func matchesScope(p PermitV1, ruleID, category, cleanPath string) bool {
	if p.Path != "" && cleanPath != "" && !strings.EqualFold(filepath.Clean(p.Path), cleanPath) {
		return false
	}
	if len(p.Scope.Rules) > 0 && !containsFold(p.Scope.Rules, ruleID) {
		return false
	}
	if len(p.Scope.Categories) > 0 && !containsFold(p.Scope.Categories, category) {
		return false
	}
	if len(p.Scope.PathPrefixes) > 0 {
		matched := false
		for _, pref := range p.Scope.PathPrefixes {
			cleanPref := strings.ToLower(filepath.Clean(strings.TrimSpace(pref)))
			if cleanPref != "" && strings.HasPrefix(cleanPath, cleanPref) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func containsFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}

func canonicalSigningDoc(p PermitV1) []byte {
	canonical, _ := json.Marshal(struct {
		Schema           string   `json:"schema"`
		PermitID         string   `json:"permit_id"`
		TrustLevel       string   `json:"trust_level"`
		SHA256           string   `json:"sha256"`
		Path             string   `json:"path"`
		AllowedParents   []string `json:"allowed_parents"`
		Rules            []string `json:"rules"`
		Categories       []string `json:"categories"`
		PathPrefixes     []string `json:"path_prefixes"`
		AutoInvalidateOn []string `json:"auto_invalidate_on"`
		ValidFrom        int64    `json:"valid_from"`
		ValidUntil       int64    `json:"valid_until"`
	}{
		Schema:           p.Schema,
		PermitID:         p.PermitID,
		TrustLevel:       p.TrustLevel,
		SHA256:           strings.ToLower(p.SHA256),
		Path:             strings.ToLower(p.Path),
		AllowedParents:   p.AllowedParents,
		Rules:            p.Scope.Rules,
		Categories:       p.Scope.Categories,
		PathPrefixes:     p.Scope.PathPrefixes,
		AutoInvalidateOn: p.AutoInvalidateOn,
		ValidFrom:        p.ValidFrom.Unix(),
		ValidUntil:       p.ValidUntil.Unix(),
	})
	hash := sha256.Sum256(canonical)
	doc := make([]byte, len(SignatureDomain)+len(hash))
	copy(doc, SignatureDomain)
	copy(doc[len(SignatureDomain):], hash[:])
	return doc
}

func (b *Broker) load() error {
	raw, err := os.ReadFile(b.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read permit store: %w", err)
	}
	if len(raw) == 0 || len(raw) > 2<<20 {
		return errors.New("permit store size invalid")
	}
	var st brokerDiskState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("decode permit store: %w", err)
	}
	for _, p := range st.Permits {
		b.permits[p.PermitID] = p
	}
	for _, r := range st.Reviews {
		b.reviews[r.ID] = r
	}
	return nil
}

func (b *Broker) saveLocked() error {
	if b.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(b.path), 0o700); err != nil {
		return err
	}
	st := brokerDiskState{Version: 1}
	for _, p := range b.permits {
		st.Permits = append(st.Permits, p)
	}
	for _, r := range b.reviews {
		st.Reviews = append(st.Reviews, r)
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(b.path), ".permits-*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, b.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
