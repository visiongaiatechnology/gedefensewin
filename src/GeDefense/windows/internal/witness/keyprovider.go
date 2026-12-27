// STATUS: PLATIN VGT SUPREME

package witness

// Key material boundaries. The witness package never generates, persists or
// exports an ML-DSA-87 private key; it asks a KeyProvider to sign one digest and
// asks for the public half only for fingerprints. The AES-256 key of the outbox
// is supplied the same way.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/visiongaiatechnology/gedefense/windows/internal/pqc"
)

// ErrKeyProvider marks a missing, malformed or unusable key provider.
var ErrKeyProvider = errors.New("witness key provider is invalid")

// KeyProvider supplies the two secrets the witness needs, without exposing them
// beyond the exact operations that require them.
type KeyProvider interface {
	// SigningPublicKey returns the ML-DSA-87 checkpoint signing public key.
	SigningPublicKey() *pqc.PublicKey
	// SignCheckpointDigest signs the 32-byte domain-separated checkpoint digest
	// with the ML-DSA-87 private key and returns a 4627-byte signature.
	SignCheckpointDigest(digest []byte) ([]byte, error)
	// OutboxKey returns the 32-byte AES-256-GCM key of the encrypted outbox.
	OutboxKey() []byte
}

type staticKeyProvider struct {
	privateKey *pqc.PrivateKey
	publicKey  *pqc.PublicKey
	outboxKey  []byte
}

// NewStaticKeyProvider returns a KeyProvider over a caller-owned ML-DSA-87
// private key and a 32-byte AES key.
func NewStaticKeyProvider(privateKey *pqc.PrivateKey, outboxKey []byte) (KeyProvider, error) {
	if privateKey == nil {
		return nil, fmt.Errorf("%w: ML-DSA-87 private key is required", ErrKeyProvider)
	}
	if len(outboxKey) != outboxKeyBytes {
		return nil, fmt.Errorf("%w: outbox key must be %d bytes", ErrKeyProvider, outboxKeyBytes)
	}
	publicKey, err := privateKey.PublicKey()
	if err != nil || publicKey == nil {
		return nil, fmt.Errorf("%w: ML-DSA-87 private key has no usable public key", ErrKeyProvider)
	}
	return &staticKeyProvider{
		privateKey: privateKey,
		publicKey:  publicKey,
		outboxKey:  append([]byte(nil), outboxKey...),
	}, nil
}

func (p *staticKeyProvider) SigningPublicKey() *pqc.PublicKey {
	return p.publicKey
}

func (p *staticKeyProvider) SignCheckpointDigest(digest []byte) ([]byte, error) {
	return pqc.Sign(p.privateKey, "VGT-WITNESS-CHECKPOINT-V1\n", digest)
}

func (p *staticKeyProvider) OutboxKey() []byte {
	return append([]byte(nil), p.outboxKey...)
}

// GenerateOutboxKey returns 32 fresh bytes from crypto/rand for AES-256-GCM.
func GenerateOutboxKey() ([]byte, error) {
	key := make([]byte, outboxKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("witness outbox key: %w", err)
	}
	return key, nil
}

// PublicKeyFingerprint returns the lowercase hex SHA-256 over the encoded
// ML-DSA-87 public key, or "" for an invalid key.
func PublicKeyFingerprint(publicKey *pqc.PublicKey) string {
	if publicKey == nil {
		return ""
	}
	digest := sha256.Sum256(publicKey.Encode())
	return hex.EncodeToString(digest[:])
}
