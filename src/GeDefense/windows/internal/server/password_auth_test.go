// STATUS: DIAMANT VGT SUPREME
package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestOperatorPasswordLifecycleLockoutAndExchangeGate(t *testing.T) {
	pwPath := filepath.Join(t.TempDir(), "auth", "operator-password.json")
	const master = "test-master-token-0123456789abcdef"
	s, h := newServer("7.0.0", master, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	s.operatorPasswordPath = pwPath
	s.peerPID = func(string) (uint32, error) { return 4242, nil }

	// 1. Default status is unconfigured.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17831/api/v1/session/password/status", nil)
	req.RemoteAddr = "127.0.0.1:50001"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("password status failed: %d %s", rec.Code, rec.Body.String())
	}
	var st map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st["configured"] != false {
		t.Fatalf("expected unconfigured password, got %+v", st)
	}

	// 2. Agent leases must never mutate password configuration.
	if !isAgentLeaseForbidden(http.MethodPost, "/api/v1/session/password/config") || !isAgentLeaseForbidden(http.MethodPost, "/api/v1/session/password/login") {
		t.Fatal("agent lease must be blocked from POST /api/v1/session/password/*")
	}

	// 3. Unauthenticated setup must fail closed.
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17831/api/v1/session/password/config", bytes.NewBufferString(`{"action":"set","newPassword":"super-secret-password-1"}`))
	req.RemoteAddr = "127.0.0.1:50001"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-VGT-Request-ID", "11111111-1111-4111-8111-111111111111")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated password setup must fail closed, got %d", rec.Code)
	}

	// 4. Short password rejected.
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17831/api/v1/session/password/config", bytes.NewBufferString(`{"action":"set","newPassword":"short"}`))
	req.RemoteAddr = "127.0.0.1:50001"
	req.Header.Set("Authorization", "Bearer "+master)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-VGT-Request-ID", "22222222-2222-4222-8222-222222222222")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("short password must be rejected with 400, got %d", rec.Code)
	}

	// 5. Configure password with master credential.
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17831/api/v1/session/password/config", bytes.NewBufferString(`{"action":"set","newPassword":"Sovereign-Operator-2026!","requireOnOpen":true}`))
	req.RemoteAddr = "127.0.0.1:50001"
	req.Header.Set("Authorization", "Bearer "+master)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-VGT-Request-ID", "33333333-3333-4333-8333-333333333333")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("set password failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Peer-PID auto-login must now require explicit password unlock (403).
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17831/api/v1/session/exchange", bytes.NewBufferString(`{}`))
	req.RemoteAddr = "127.0.0.1:50001"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:17831")
	req.Header.Set("X-VGT-Request-ID", "44444444-4444-4444-8444-444444444444")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("exchange must require password unlock, got %d %s", rec.Code, rec.Body.String())
	}
	var ex map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &ex)
	if ex["passwordRequired"] != true {
		t.Fatalf("expected passwordRequired=true, got %+v", ex)
	}

	// 7. Correct password login sets HttpOnly VGTSESSION cookie.
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17831/api/v1/session/password/login", bytes.NewBufferString(`{"password":"Sovereign-Operator-2026!"}`))
	req.RemoteAddr = "127.0.0.1:50001"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:17831")
	req.Header.Set("X-VGT-Request-ID", "55555555-5555-4555-8555-555555555555")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("password login failed: %d %s", rec.Code, rec.Body.String())
	}
	var sessCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "VGTSESSION" {
			sessCookie = c
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly {
		t.Fatalf("expected HttpOnly VGTSESSION cookie, got %+v", sessCookie)
	}

	// 8. Changing password via cookie session requires currentPassword.
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17831/api/v1/session/password/config", bytes.NewBufferString(`{"action":"disable","currentPassword":"wrong-password-123"}`))
	req.RemoteAddr = "127.0.0.1:50001"
	req.AddCookie(sessCookie)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:17831")
	req.Header.Set("X-VGT-Request-ID", "66666666-6666-4666-8666-666666666666")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disable with wrong currentPassword must return 403, got %d", rec.Code)
	}

	// 9. Five wrong logins trigger 429 lockout.
	for i := 0; i < operatorPasswordMaxFailures; i++ {
		req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17831/api/v1/session/password/login", bytes.NewBufferString(`{"password":"wrong-password"}`))
		req.RemoteAddr = "127.0.0.1:50001"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://127.0.0.1:17831")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		want := http.StatusUnauthorized
		if i == operatorPasswordMaxFailures-1 {
			want = http.StatusTooManyRequests
		}
		if rec.Code != want {
			t.Fatalf("attempt %d: got %d, want %d", i+1, rec.Code, want)
		}
	}
}
