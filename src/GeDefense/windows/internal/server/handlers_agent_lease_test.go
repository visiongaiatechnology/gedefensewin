// STATUS: DIAMANT VGT SUPREME
package server

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/agentlease"
)

func newTestRequestID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

func TestAgentLeaseRoutesAndFailClosedGuards(t *testing.T) {
	now := time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)
	srv, handler := newServer("7.0.0", "master-test-token-0123456789abcdef0123456789", nil, nil, nil, nil, nil, nil, nil, nil, nil)
	srv.agentLeaseDir = t.TempDir()
	srv.now = func() time.Time { return now }

	doReq := func(method, path, authHeader, leaseHeader, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://127.0.0.1:17831"+path, bytes.NewBufferString(body))
		req.RemoteAddr = "127.0.0.1:54321"
		req.Host = "127.0.0.1:17831"
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		if leaseHeader != "" {
			req.Header.Set("X-VGT-Agent-Lease", leaseHeader)
		}
		if method != http.MethodGet {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-VGT-Request-ID", newTestRequestID(t))
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Default: no lease -> rejected.
	if rec := doReq(http.MethodGet, "/api/v1/session/state", "", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without credential, got %d", rec.Code)
	}

	// Grant a read-only 12h Antigravity lease using master token.
	grantRec := doReq(http.MethodPost, "/api/v1/agent-lease/grant", "Bearer master-test-token-0123456789abcdef0123456789", "",
		`{"client":"antigravity","label":"Setup Test","scopes":["read"],"ttl_hours":12,"reason":"Operator granted read-only diagnostics"}`)
	if grantRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on grant, got %d: %s", grantRec.Code, grantRec.Body.String())
	}
	var granted agentlease.GrantResult
	if err := json.Unmarshal(grantRec.Body.Bytes(), &granted); err != nil {
		t.Fatalf("decode grant: %v", err)
	}
	if granted.Token == "" || granted.Lease.Client != "antigravity" {
		t.Fatalf("unexpected grant payload: %+v", granted)
	}

	// Lease can read session state.
	stateRec := doReq(http.MethodGet, "/api/v1/session/state", "", granted.Token, "")
	if stateRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on session/state with valid lease, got %d: %s", stateRec.Code, stateRec.Body.String())
	}

	// Read-only lease cannot grant another lease or access window/admin routes.
	if rec := doReq(http.MethodPost, "/api/v1/agent-lease/grant", "", granted.Token, `{"client":"deepseek","scopes":["read"],"reason":"Escalation attempt here"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on self-grant, got %d", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/api/v1/window/state", "", granted.Token, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on window/state, got %d", rec.Code)
	}

	// Grant policy-scoped lease and ensure it STILL cannot mint leases or alter Guardian!
	policyRec := doReq(http.MethodPost, "/api/v1/agent-lease/grant", "Bearer master-test-token-0123456789abcdef0123456789", "",
		`{"client":"deepseek","label":"Policy Tuning","scopes":["read","policy"],"ttl_hours":12,"reason":"Operator approved policy tuning"}`)
	if policyRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 on policy grant, got %d: %s", policyRec.Code, policyRec.Body.String())
	}
	var policyGranted agentlease.GrantResult
	_ = json.Unmarshal(policyRec.Body.Bytes(), &policyGranted)
	if rec := doReq(http.MethodPost, "/api/v1/agent-lease/grant", "", policyGranted.Token, `{"client":"deepseek","scopes":["read"],"reason":"Attempt re-grant escalation"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when policy lease tries to mint lease, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/guardian/pair/cancel", "", policyGranted.Token, `{}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when policy lease tries to alter guardian, got %d", rec.Code)
	}

	// Reject >12h TTL.
	if rec := doReq(http.MethodPost, "/api/v1/agent-lease/grant", "Bearer master-test-token-0123456789abcdef0123456789", "",
		`{"client":"antigravity","scopes":["read"],"ttl_hours":24,"reason":"Attempt 24 hour lease"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on 24h ttl, got %d", rec.Code)
	}

	// Revoke immediately blocks access.
	if rec := doReq(http.MethodPost, "/api/v1/agent-lease/"+granted.Lease.ID+"/revoke", "Bearer master-test-token-0123456789abcdef0123456789", "", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on revoke, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/session/state", "", granted.Token, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revoke, got %d", rec.Code)
	}

	// Expiry at 12h blocks remaining lease.
	now = now.Add(agentlease.MaxTTL)
	if rec := doReq(http.MethodGet, "/api/v1/session/state", "", policyGranted.Token, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after 12h expiry, got %d", rec.Code)
	}
}
