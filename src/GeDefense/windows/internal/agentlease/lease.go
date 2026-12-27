// STATUS: DIAMANT VGT SUPREME
// Package agentlease implements operator-approved, time-limited (max 12h),
// ML-DSA-87-signed loopback leases for local AI agents (Antigravity, DeepSeek).
//
// Security invariants:
//   - No MCP server and no remote listener: leases authenticate strictly against
//     the existing loopback control plane (127.0.0.1:17831).
//   - Fail-closed default: zero active leases means zero agent access.
//   - Hard TTL ceiling: MaxTTL is strictly 12 hours; unlimited leases are rejected.
//   - Plaintext secret tokens are returned exactly once on Grant and never
//     persisted; only their SHA-256 digest and ML-DSA-87 signature are stored.
//   - Scope ceiling: only read, operate, and policy are permitted (never window
//     and never master break-glass authority).
package agentlease

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	platformatomic "github.com/visiongaiatechnology/gedefense/windows/internal/platform/atomic"
	"github.com/visiongaiatechnology/gedefense/windows/internal/pqc"
)

const (
	// TokenPrefix identifies an agent lease credential on the wire.
	TokenPrefix = "vgtal1."
	// SchemaVersion identifies the exported .vgt-agent.json bundle format.
	SchemaVersion = "vgt-agent-lease-v1"
	// ProductID matches the Windows product identity in Companion/Agent bundles.
	ProductID = "gedefense-windows"
	// SignerAlg names the post-quantum signature scheme used for leases.
	SignerAlg = "ML-DSA-87"
	// Domain is the FIPS 204 context string for agent-lease signatures.
	// Ends with "\n" to satisfy pqc.ValidateDomain.
	Domain = "VGT-AGENT-LEASE-V1\n"
	// DefaultEndpoint is the strict loopback control-plane origin.
	DefaultEndpoint = "http://127.0.0.1:17831"
	// DefaultTTL is the standard operator-approved lease duration.
	DefaultTTL = 12 * time.Hour
	// MaxTTL is the hard ceiling enforced on both Grant and Verify.
	MaxTTL = 12 * time.Hour
	// MinTTL prevents degenerate zero/negative lifetimes.
	MinTTL = 5 * time.Minute
	// MaxActiveLeases bounds concurrent active leases.
	MaxActiveLeases = 16
	// MaxLabelLen bounds optional human-readable labels.
	MaxLabelLen = 64
	// MaxReasonLen bounds operator grant reasons.
	MaxReasonLen = 512
	// MinReasonLen enforces non-trivial operator attribution.
	MinReasonLen = 8

	keyFileName   = "agent-lease.key"
	pubFileName   = "agent-lease.pub"
	stateFileName = "leases.json"
	idBytes       = 8
	secretBytes   = 32
)

var (
	idRE    = regexp.MustCompile(`^[0-9a-f]{16}$`)
	labelRE = regexp.MustCompile(`^[A-Za-z0-9 ._\-/:]{1,64}$`)

	// ErrInvalidClient indicates an unsupported agent client kind.
	ErrInvalidClient = errors.New("agentlease: client must be antigravity or deepseek")
	// ErrInvalidLabel indicates disallowed characters or length in label.
	ErrInvalidLabel = errors.New("agentlease: invalid lease label")
	// ErrInvalidScope indicates an empty, unknown, or disallowed scope.
	ErrInvalidScope = errors.New("agentlease: invalid lease scope")
	// ErrInvalidTTL indicates a requested TTL outside [MinTTL, MaxTTL].
	ErrInvalidTTL = errors.New("agentlease: ttl must be between 5m and 12h")
	// ErrInvalidReason indicates a missing or out-of-bounds operator reason.
	ErrInvalidReason = errors.New("agentlease: reason must be between 8 and 512 characters")
	// ErrMaxLeasesReached indicates the active lease table is full.
	ErrMaxLeasesReached = errors.New("agentlease: maximum active leases reached")
	// ErrInvalidToken indicates a malformed, unknown, or mismatched token.
	ErrInvalidToken = errors.New("agentlease: invalid lease token")
	// ErrLeaseExpired indicates a lease whose 12h window has elapsed.
	ErrLeaseExpired = errors.New("agentlease: lease expired")
	// ErrLeaseNotFound indicates an unknown lease identifier.
	ErrLeaseNotFound = errors.New("agentlease: lease not found")
	// ErrSignatureInvalid indicates a failed ML-DSA-87 lease signature check.
	ErrSignatureInvalid = errors.New("agentlease: lease signature verification failed")
)

// Lease is the public metadata view of an active operator-approved agent lease.
// It never contains the bearer secret or its hash.
type Lease struct {
	ID            string   `json:"id"`
	Client        string   `json:"client"`
	Label         string   `json:"label"`
	Scopes        []string `json:"scopes"`
	IssuedAt      string   `json:"issued_at"`
	ExpiresAt     string   `json:"expires_at"`
	LastUsedAt    string   `json:"last_used_at,omitempty"`
	UseCount      uint64   `json:"use_count"`
	ReasonSHA256  string   `json:"reason_sha256"`
	SignerAlg     string   `json:"signer_alg"`
	SignerPubHash string   `json:"signer_pubkey_sha256"`
	Signature     string   `json:"signature"`
	RemainingSec  int64    `json:"remaining_seconds"`
}

type storedLease struct {
	ID           string   `json:"id"`
	Client       string   `json:"client"`
	Label        string   `json:"label"`
	Scopes       []string `json:"scopes"`
	IssuedAt     string   `json:"issued_at"`
	ExpiresAt    string   `json:"expires_at"`
	LastUsedAt   string   `json:"last_used_at,omitempty"`
	UseCount     uint64   `json:"use_count"`
	ReasonSHA256 string   `json:"reason_sha256"`
	SecretSHA256 string   `json:"secret_sha256"`
	Signature    string   `json:"signature"`
	Revoked      bool     `json:"revoked,omitempty"`
}

type persistedState struct {
	Version int           `json:"version"`
	Leases  []storedLease `json:"leases"`
}

// GrantRequest specifies parameters for minting a new time-limited lease.
type GrantRequest struct {
	Client string
	Label  string
	Scopes []string
	TTL    time.Duration
	Reason string
}

// ExportDocument is the local .vgt-agent.json bundle consumed by the
// Antigravity and DeepSeek extensions. It contains the one-time token and is
// never stored on disk by the server.
type ExportDocument struct {
	Schema        string   `json:"schema"`
	Product       string   `json:"product"`
	Endpoint      string   `json:"endpoint"`
	LeaseID       string   `json:"lease_id"`
	Client        string   `json:"client"`
	Label         string   `json:"label"`
	Scopes        []string `json:"scopes"`
	IssuedAt      string   `json:"issued_at"`
	ExpiresAt     string   `json:"expires_at"`
	MaxTTLSeconds int64    `json:"max_ttl_seconds"`
	SignerAlg     string   `json:"signer_alg"`
	SignerPubHash string   `json:"signer_pubkey_sha256"`
	Signature     string   `json:"signature"`
	Token         string   `json:"token"`
}

// GrantResult returns the public lease record, the one-time token, and its
// ready-to-download extension bundle.
type GrantResult struct {
	Lease    Lease          `json:"lease"`
	Token    string         `json:"token"`
	Filename string         `json:"filename"`
	Document ExportDocument `json:"document"`
}

// Status summarizes the live agent-lease posture for the dashboard.
type Status struct {
	Enabled       bool    `json:"enabled"`
	NoMCP         bool    `json:"no_mcp"`
	Endpoint      string  `json:"endpoint"`
	SignerAlg     string  `json:"signer_alg"`
	SignerPubHash string  `json:"signer_pubkey_sha256"`
	MaxTTLSeconds int64   `json:"max_ttl_seconds"`
	ActiveCount   int     `json:"active_count"`
	MaxActive     int     `json:"max_active"`
	Leases        []Lease `json:"leases"`
}

// Manager manages ML-DSA-87-signed, revocable, max-12h local agent leases.
type Manager struct {
	mu      sync.Mutex
	dir     string
	sk      *pqc.PrivateKey
	pk      *pqc.PublicKey
	pubHash string
	now     func() time.Time
	leases  map[string]*storedLease
}

// NewManager initializes a Manager rooted at dir. It loads or generates the
// persistent ML-DSA-87 signing keypair and loads non-expired metadata.
func NewManager(dir string, clock func() time.Time) (*Manager, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("agentlease: state directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("agentlease: create state dir: %w", err)
	}
	if clock == nil {
		clock = time.Now
	}
	sk, pk, err := loadOrCreateKey(dir)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(pk.Encode())
	m := &Manager{
		dir:     dir,
		sk:      sk,
		pk:      pk,
		pubHash: hex.EncodeToString(sum[:]),
		now:     clock,
		leases:  make(map[string]*storedLease),
	}
	if err := m.loadStateLocked(); err != nil {
		return nil, err
	}
	return m, nil
}

// Close zeroizes the in-memory ML-DSA-87 signing seed.
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sk != nil {
		m.sk.Zeroize()
		m.sk = nil
	}
}

func loadOrCreateKey(dir string) (*pqc.PrivateKey, *pqc.PublicKey, error) {
	keyPath := filepath.Join(dir, keyFileName)
	pubPath := filepath.Join(dir, pubFileName)
	if rawSeed, err := os.ReadFile(keyPath); err == nil {
		sk, err := pqc.DecodePrivateKey(rawSeed)
		if err != nil {
			return nil, nil, fmt.Errorf("agentlease: invalid signing key: %w", err)
		}
		pk, err := sk.PublicKey()
		if err != nil {
			sk.Zeroize()
			return nil, nil, fmt.Errorf("agentlease: derive public key: %w", err)
		}
		if rawPub, err := os.ReadFile(pubPath); err == nil {
			if subtle.ConstantTimeCompare(rawPub, pk.Encode()) != 1 {
				_ = platformatomic.WriteFile(pubPath, ".vgt-agent-pub-*.tmp", pk.Encode())
			}
		} else {
			_ = platformatomic.WriteFile(pubPath, ".vgt-agent-pub-*.tmp", pk.Encode())
		}
		return sk, pk, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("agentlease: read signing key: %w", err)
	}
	sk, pk, err := pqc.GenerateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("agentlease: generate ML-DSA-87 key: %w", err)
	}
	seed, err := sk.Encode()
	if err != nil {
		sk.Zeroize()
		return nil, nil, err
	}
	defer clear(seed)
	if err := platformatomic.WriteFile(keyPath, ".vgt-agent-key-*.tmp", seed); err != nil {
		sk.Zeroize()
		return nil, nil, fmt.Errorf("agentlease: persist signing key: %w", err)
	}
	if err := platformatomic.WriteFile(pubPath, ".vgt-agent-pub-*.tmp", pk.Encode()); err != nil {
		sk.Zeroize()
		return nil, nil, fmt.Errorf("agentlease: persist public key: %w", err)
	}
	return sk, pk, nil
}

func (m *Manager) loadStateLocked() error {
	path := filepath.Join(m.dir, stateFileName)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("agentlease: read lease store: %w", err)
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("agentlease: parse lease store: %w", err)
	}
	now := m.now().UTC()
	for i := range st.Leases {
		rec := st.Leases[i]
		if rec.Revoked || !idRE.MatchString(rec.ID) {
			continue
		}
		if err := m.verifyRecordSignature(&rec); err != nil {
			continue
		}
		exp, err := time.Parse(time.RFC3339, rec.ExpiresAt)
		if err != nil || !now.Before(exp) {
			continue
		}
		issued, err := time.Parse(time.RFC3339, rec.IssuedAt)
		if err != nil || exp.Sub(issued) > MaxTTL || exp.Before(issued) {
			continue
		}
		cp := rec
		m.leases[cp.ID] = &cp
	}
	return nil
}

func (m *Manager) saveStateLocked() error {
	st := persistedState{
		Version: 1,
		Leases:  make([]storedLease, 0, len(m.leases)),
	}
	for _, rec := range m.leases {
		if rec != nil && !rec.Revoked {
			st.Leases = append(st.Leases, *rec)
		}
	}
	sort.Slice(st.Leases, func(i, j int) bool {
		return st.Leases[i].IssuedAt < st.Leases[j].IssuedAt
	})
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return platformatomic.WriteFile(filepath.Join(m.dir, stateFileName), ".vgt-agent-leases-*.tmp", raw)
}

func (m *Manager) pruneExpiredLocked(now time.Time) bool {
	changed := false
	for id, rec := range m.leases {
		if rec == nil || rec.Revoked {
			delete(m.leases, id)
			changed = true
			continue
		}
		exp, err := time.Parse(time.RFC3339, rec.ExpiresAt)
		issued, err2 := time.Parse(time.RFC3339, rec.IssuedAt)
		if err != nil || err2 != nil || !now.Before(exp) || exp.Sub(issued) > MaxTTL {
			delete(m.leases, id)
			changed = true
		}
	}
	return changed
}

func normalizeClient(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "antigravity":
		return "antigravity", nil
	case "deepseek":
		return "deepseek", nil
	default:
		return "", ErrInvalidClient
	}
}

func normalizeScopes(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{"read"}, nil
	}
	hasRead := false
	hasOperate := false
	hasPolicy := false
	for _, s := range raw {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "read":
			hasRead = true
		case "operate":
			hasOperate = true
		case "policy":
			hasPolicy = true
		default:
			return nil, ErrInvalidScope
		}
	}
	if !hasRead {
		return nil, ErrInvalidScope
	}
	out := []string{"read"}
	if hasOperate {
		out = append(out, "operate")
	}
	if hasPolicy {
		out = append(out, "policy")
	}
	return out, nil
}

func normalizeLabel(client, raw string) (string, error) {
	label := strings.TrimSpace(raw)
	if label == "" {
		if client == "antigravity" {
			return "Antigravity Agent", nil
		}
		return "DeepSeek Agent", nil
	}
	if len(label) > MaxLabelLen || !labelRE.MatchString(label) {
		return "", ErrInvalidLabel
	}
	return label, nil
}

func canonicalBytes(rec *storedLease) []byte {
	payload := struct {
		Schema       string   `json:"schema"`
		Product      string   `json:"product"`
		ID           string   `json:"id"`
		Client       string   `json:"client"`
		Label        string   `json:"label"`
		Scopes       []string `json:"scopes"`
		IssuedAt     string   `json:"issued_at"`
		ExpiresAt    string   `json:"expires_at"`
		ReasonSHA256 string   `json:"reason_sha256"`
		SecretSHA256 string   `json:"secret_sha256"`
	}{
		Schema:       SchemaVersion,
		Product:      ProductID,
		ID:           rec.ID,
		Client:       rec.Client,
		Label:        rec.Label,
		Scopes:       rec.Scopes,
		IssuedAt:     rec.IssuedAt,
		ExpiresAt:    rec.ExpiresAt,
		ReasonSHA256: rec.ReasonSHA256,
		SecretSHA256: rec.SecretSHA256,
	}
	raw, _ := json.Marshal(payload)
	return raw
}

func (m *Manager) verifyRecordSignature(rec *storedLease) error {
	sig, err := base64.RawURLEncoding.DecodeString(rec.Signature)
	if err != nil || len(sig) != pqc.MLDSA87SignatureSize {
		return ErrSignatureInvalid
	}
	if err := pqc.Verify(m.pk, Domain, canonicalBytes(rec), sig); err != nil {
		return ErrSignatureInvalid
	}
	return nil
}

func (m *Manager) toPublicLease(rec *storedLease, now time.Time) Lease {
	exp, _ := time.Parse(time.RFC3339, rec.ExpiresAt)
	rem := int64(exp.Sub(now).Seconds())
	if rem < 0 {
		rem = 0
	}
	scopes := make([]string, len(rec.Scopes))
	copy(scopes, rec.Scopes)
	return Lease{
		ID:            rec.ID,
		Client:        rec.Client,
		Label:         rec.Label,
		Scopes:        scopes,
		IssuedAt:      rec.IssuedAt,
		ExpiresAt:     rec.ExpiresAt,
		LastUsedAt:    rec.LastUsedAt,
		UseCount:      rec.UseCount,
		ReasonSHA256:  rec.ReasonSHA256,
		SignerAlg:     SignerAlg,
		SignerPubHash: m.pubHash,
		Signature:     rec.Signature,
		RemainingSec:  rem,
	}
}

// Grant mints a new ML-DSA-87-signed, max-12h agent lease.
func (m *Manager) Grant(req GrantRequest) (GrantResult, error) {
	client, err := normalizeClient(req.Client)
	if err != nil {
		return GrantResult{}, err
	}
	label, err := normalizeLabel(client, req.Label)
	if err != nil {
		return GrantResult{}, err
	}
	scopes, err := normalizeScopes(req.Scopes)
	if err != nil {
		return GrantResult{}, err
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if ttl < MinTTL || ttl > MaxTTL {
		return GrantResult{}, ErrInvalidTTL
	}
	reason := strings.TrimSpace(req.Reason)
	if len(reason) < MinReasonLen || len(reason) > MaxReasonLen {
		return GrantResult{}, ErrInvalidReason
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sk == nil {
		return GrantResult{}, errors.New("agentlease: manager is closed")
	}
	now := m.now().UTC()
	m.pruneExpiredLocked(now)
	if len(m.leases) >= MaxActiveLeases {
		return GrantResult{}, ErrMaxLeasesReached
	}

	var idBuf [idBytes]byte
	if _, err := rand.Read(idBuf[:]); err != nil {
		return GrantResult{}, err
	}
	id := hex.EncodeToString(idBuf[:])

	var secretBuf [secretBytes]byte
	if _, err := rand.Read(secretBuf[:]); err != nil {
		return GrantResult{}, err
	}
	defer clear(secretBuf[:])
	secretEnc := base64.RawURLEncoding.EncodeToString(secretBuf[:])
	secretSum := sha256.Sum256([]byte(secretEnc))
	reasonSum := sha256.Sum256([]byte(reason))

	rec := &storedLease{
		ID:           id,
		Client:       client,
		Label:        label,
		Scopes:       scopes,
		IssuedAt:     now.Format(time.RFC3339),
		ExpiresAt:    now.Add(ttl).Format(time.RFC3339),
		ReasonSHA256: hex.EncodeToString(reasonSum[:]),
		SecretSHA256: hex.EncodeToString(secretSum[:]),
	}
	sig, err := pqc.Sign(m.sk, Domain, canonicalBytes(rec))
	if err != nil {
		return GrantResult{}, err
	}
	rec.Signature = base64.RawURLEncoding.EncodeToString(sig)

	m.leases[id] = rec
	if err := m.saveStateLocked(); err != nil {
		delete(m.leases, id)
		return GrantResult{}, err
	}

	token := TokenPrefix + id + "." + secretEnc
	pub := m.toPublicLease(rec, now)
	doc := ExportDocument{
		Schema:        SchemaVersion,
		Product:       ProductID,
		Endpoint:      DefaultEndpoint,
		LeaseID:       id,
		Client:        client,
		Label:         label,
		Scopes:        pub.Scopes,
		IssuedAt:      rec.IssuedAt,
		ExpiresAt:     rec.ExpiresAt,
		MaxTTLSeconds: int64(MaxTTL.Seconds()),
		SignerAlg:     SignerAlg,
		SignerPubHash: m.pubHash,
		Signature:     rec.Signature,
		Token:         token,
	}
	return GrantResult{
		Lease:    pub,
		Token:    token,
		Filename: fmt.Sprintf("gedefense-%s-%s.vgt-agent.json", client, id[:8]),
		Document: doc,
	}, nil
}

// Verify validates a wire token against expiry, revocation, constant-time
// secret hash, and the ML-DSA-87 signature over canonical lease metadata.
func (m *Manager) Verify(rawToken string) (Lease, error) {
	if !strings.HasPrefix(rawToken, TokenPrefix) {
		return Lease{}, ErrInvalidToken
	}
	rest := strings.TrimPrefix(rawToken, TokenPrefix)
	parts := strings.Split(rest, ".")
	if len(parts) != 2 || !idRE.MatchString(parts[0]) || len(parts[1]) < 40 || len(parts[1]) > 64 {
		return Lease{}, ErrInvalidToken
	}
	id, secretEnc := parts[0], parts[1]
	providedSum := sha256.Sum256([]byte(secretEnc))
	providedHex := hex.EncodeToString(providedSum[:])

	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	rec, ok := m.leases[id]
	if !ok || rec == nil || rec.Revoked {
		if m.pruneExpiredLocked(now) {
			_ = m.saveStateLocked()
		}
		return Lease{}, ErrInvalidToken
	}
	exp, err := time.Parse(time.RFC3339, rec.ExpiresAt)
	issued, err2 := time.Parse(time.RFC3339, rec.IssuedAt)
	if err != nil || err2 != nil || !now.Before(exp) || exp.Sub(issued) > MaxTTL {
		delete(m.leases, id)
		_ = m.saveStateLocked()
		return Lease{}, ErrLeaseExpired
	}
	if subtle.ConstantTimeCompare([]byte(providedHex), []byte(rec.SecretSHA256)) != 1 {
		return Lease{}, ErrInvalidToken
	}
	if err := m.verifyRecordSignature(rec); err != nil {
		return Lease{}, err
	}
	rec.LastUsedAt = now.Format(time.RFC3339)
	rec.UseCount++
	return m.toPublicLease(rec, now), nil
}

// Status returns the non-secret summary of active leases.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	if m.pruneExpiredLocked(now) {
		_ = m.saveStateLocked()
	}
	leases := make([]Lease, 0, len(m.leases))
	for _, rec := range m.leases {
		if rec != nil && !rec.Revoked {
			leases = append(leases, m.toPublicLease(rec, now))
		}
	}
	sort.Slice(leases, func(i, j int) bool {
		return leases[i].IssuedAt > leases[j].IssuedAt
	})
	return Status{
		Enabled:       len(leases) > 0,
		NoMCP:         true,
		Endpoint:      DefaultEndpoint,
		SignerAlg:     SignerAlg,
		SignerPubHash: m.pubHash,
		MaxTTLSeconds: int64(MaxTTL.Seconds()),
		ActiveCount:   len(leases),
		MaxActive:     MaxActiveLeases,
		Leases:        leases,
	}
}

// Revoke immediately invalidates a single lease by ID.
func (m *Manager) Revoke(id string) error {
	id = strings.TrimSpace(id)
	if !idRE.MatchString(id) {
		return ErrLeaseNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.leases[id]
	if !ok || rec == nil {
		return ErrLeaseNotFound
	}
	rec.Revoked = true
	delete(m.leases, id)
	return m.saveStateLocked()
}

// RevokeAll immediately invalidates every active agent lease.
func (m *Manager) RevokeAll() (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	count := len(m.leases)
	m.leases = make(map[string]*storedLease)
	if err := m.saveStateLocked(); err != nil {
		return count, err
	}
	return count, nil
}
