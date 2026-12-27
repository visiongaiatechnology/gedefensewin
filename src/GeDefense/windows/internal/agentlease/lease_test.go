// STATUS: DIAMANT VGT SUPREME
package agentlease

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGrantVerifyRevokeAnd12HourExpiry(t *testing.T) {
	now := time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	dir := t.TempDir()

	mgr, err := NewManager(dir, clock)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	if st := mgr.Status(); st.Enabled || st.ActiveCount != 0 || !st.NoMCP {
		t.Fatalf("expected empty default-off status, got %+v", st)
	}

	grant, err := mgr.Grant(GrantRequest{
		Client: "antigravity",
		Label:  "Dev Workstation",
		Scopes: []string{"read", "operate"},
		Reason: "Operator approved 12h tuning session",
	})
	if err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if !strings.HasPrefix(grant.Token, TokenPrefix) {
		t.Fatalf("unexpected token prefix: %s", grant.Token)
	}
	if grant.Document.MaxTTLSeconds != int64(MaxTTL.Seconds()) {
		t.Fatalf("expected 12h cap, got %d", grant.Document.MaxTTLSeconds)
	}
	if grant.Lease.SignerAlg != SignerAlg {
		t.Fatalf("expected ML-DSA-87 signer, got %s", grant.Lease.SignerAlg)
	}

	// Ensure plaintext secret never hits disk.
	rawState, err := os.ReadFile(filepath.Join(dir, stateFileName))
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	if strings.Contains(string(rawState), grant.Token) {
		t.Fatal("plaintext token leaked into persisted lease store")
	}

	verified, err := mgr.Verify(grant.Token)
	if err != nil {
		t.Fatalf("Verify valid token: %v", err)
	}
	if verified.ID != grant.Lease.ID || verified.Client != "antigravity" || verified.UseCount != 1 {
		t.Fatalf("unexpected verified lease: %+v", verified)
	}

	// Tampered secret fails closed.
	badToken := grant.Token[:len(grant.Token)-1] + "X"
	if badToken == grant.Token {
		badToken = grant.Token[:len(grant.Token)-1] + "Y"
	}
	if _, err := mgr.Verify(badToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for tampered secret, got %v", err)
	}

	// Reload from disk preserves valid lease and verifies ML-DSA-87 signature.
	mgr2, err := NewManager(dir, clock)
	if err != nil {
		t.Fatalf("reload NewManager: %v", err)
	}
	defer mgr2.Close()
	if _, err := mgr2.Verify(grant.Token); err != nil {
		t.Fatalf("Verify after reload failed: %v", err)
	}

	// Advancing to exact 12h boundary expires the lease.
	now = now.Add(MaxTTL)
	if _, err := mgr2.Verify(grant.Token); !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("expected ErrLeaseExpired at 12h, got %v", err)
	}
	if st := mgr2.Status(); st.Enabled || st.ActiveCount != 0 {
		t.Fatalf("expected zero active leases after expiry, got %+v", st)
	}
}

func TestGrantEnforcesHardBounds(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(dir, time.Now)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	// >12h rejected
	if _, err := mgr.Grant(GrantRequest{
		Client: "deepseek",
		Scopes: []string{"read"},
		TTL:    12*time.Hour + time.Minute,
		Reason: "Attempt excessive lease lifetime",
	}); !errors.Is(err, ErrInvalidTTL) {
		t.Fatalf("expected ErrInvalidTTL, got %v", err)
	}

	// window / master scopes rejected
	for _, scope := range []string{"window", "master", "admin"} {
		if _, err := mgr.Grant(GrantRequest{
			Client: "deepseek",
			Scopes: []string{"read", scope},
			Reason: "Attempt disallowed scope escalation",
		}); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("expected ErrInvalidScope for %s, got %v", scope, err)
		}
	}

	// unknown client rejected
	if _, err := mgr.Grant(GrantRequest{
		Client: "unknown-agent",
		Scopes: []string{"read"},
		Reason: "Attempt unknown agent client",
	}); !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("expected ErrInvalidClient, got %v", err)
	}

	// Revoke & RevokeAll
	g1, err := mgr.Grant(GrantRequest{Client: "deepseek", Scopes: []string{"read"}, Reason: "Valid deepseek lease one"})
	if err != nil {
		t.Fatalf("Grant g1: %v", err)
	}
	g2, err := mgr.Grant(GrantRequest{Client: "antigravity", Scopes: []string{"read", "policy"}, Reason: "Valid antigravity lease two"})
	if err != nil {
		t.Fatalf("Grant g2: %v", err)
	}
	if err := mgr.Revoke(g1.Lease.ID); err != nil {
		t.Fatalf("Revoke g1: %v", err)
	}
	if _, err := mgr.Verify(g1.Token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected revoked lease rejection, got %v", err)
	}
	count, err := mgr.RevokeAll()
	if err != nil || count != 1 {
		t.Fatalf("RevokeAll: count=%d err=%v", count, err)
	}
	if _, err := mgr.Verify(g2.Token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected revoked-all lease rejection, got %v", err)
	}
}
