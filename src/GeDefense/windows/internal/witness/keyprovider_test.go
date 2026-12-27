// STATUS: PLATIN VGT SUPREME

package witness

import (
	"bytes"
	"errors"
	"github.com/visiongaiatechnology/gedefense/windows/internal/pqc"
	"testing"
)

func TestNewStaticKeyProvider(t *testing.T) {
	privateKey, publicKey, err := pqc.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	outboxKey := bytes.Repeat([]byte{0x42}, outboxKeyBytes)
	provider, err := NewStaticKeyProvider(privateKey, outboxKey)
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	if !bytes.Equal(provider.SigningPublicKey().Encode(), publicKey.Encode()) {
		t.Fatal("provider returned a different public key")
	}
	if !bytes.Equal(provider.OutboxKey(), outboxKey) {
		t.Fatal("provider returned a different outbox key")
	}
	outboxKey[0] ^= 0xff
	if bytes.Equal(provider.OutboxKey(), outboxKey) {
		t.Fatal("provider aliased the caller's outbox key")
	}
	_ = provider.SigningPublicKey()
	if _, err := NewStaticKeyProvider(nil, outboxKey); !errors.Is(err, ErrKeyProvider) {
		t.Fatalf("nil private key error is %v", err)
	}
	if _, err := NewStaticKeyProvider(privateKey, []byte("short")); !errors.Is(err, ErrKeyProvider) {
		t.Fatalf("short outbox key error is %v", err)
	}
}

func TestStaticKeyProviderSignsAndFingerprint(t *testing.T) {
	provider, _ := newTestKeyProvider(t)
	publicKey := provider.SigningPublicKey()
	fingerprint := PublicKeyFingerprint(publicKey)
	if len(fingerprint) != 64 || !validLowerHex(fingerprint) {
		t.Fatalf("fingerprint %q is not a lowercase hex SHA-256 digest", fingerprint)
	}
	if PublicKeyFingerprint(nil) != "" {
		t.Fatal("invalid public key produced a fingerprint")
	}
	digest := []byte("a 32-byte digest used for signing!!")
	signature, err := provider.SignCheckpointDigest(digest)
	if err != nil {
		t.Fatalf("SignCheckpointDigest: %v", err)
	}
	if len(signature) != pqc.MLDSA87SignatureSize || pqc.Verify(publicKey, "VGT-WITNESS-CHECKPOINT-V1\n", digest, signature) != nil {
		t.Fatal("provider signature does not verify")
	}
}

func TestGenerateOutboxKey(t *testing.T) {
	first, err := GenerateOutboxKey()
	if err != nil {
		t.Fatalf("GenerateOutboxKey: %v", err)
	}
	second, err := GenerateOutboxKey()
	if err != nil {
		t.Fatalf("GenerateOutboxKey: %v", err)
	}
	if len(first) != outboxKeyBytes || len(second) != outboxKeyBytes {
		t.Fatalf("generated keys have lengths %d and %d", len(first), len(second))
	}
	if bytes.Equal(first, second) {
		t.Fatal("two generated outbox keys are identical")
	}
}
