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

func TestWAFEndpointsAuthAndInspect(t *testing.T) {
	_, handler := newServer("7.0.0", "test-master-token-0123456789abcdef", nil, nil, nil, nil, nil, nil, nil, nil, nil)

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17831/api/v1/waf/status", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
		t.Fatalf("unauthenticated /api/v1/waf/status must fail closed, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17831/api/v1/waf/status", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("Authorization", "Bearer test-master-token-0123456789abcdef")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("master /api/v1/waf/status failed: %d %s", rec.Code, rec.Body.String())
	}
	var status map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["enabled"] != false {
		t.Fatalf("WAF must default to enabled=false, got %v", status["enabled"])
	}

	// Reject non-loopback upstream (anti-SSRF/open-proxy)
	badCfg := `{"enabled":true,"listenAddr":"127.0.0.1:18089","upstreamUrl":"http://evil.invalid:80","mode":"block"}`
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17831/api/v1/waf/config", bytes.NewBufferString(badCfg))
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("Authorization", "Bearer test-master-token-0123456789abcdef")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-VGT-Request-ID", "11111111-1111-4111-8111-111111111111")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("external upstream config must be rejected with 400, got %d %s", rec.Code, rec.Body.String())
	}

	// Stateless dry-run inspection catches SQLi + Killerdom
	payload := `{"method":"GET","uri":"/search?q=1+UNION+SELECT+password+FROM+users"}`
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17831/api/v1/waf/inspect", bytes.NewBufferString(payload))
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("Authorization", "Bearer test-master-token-0123456789abcdef")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-VGT-Request-ID", "22222222-2222-4222-8222-222222222222")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("inspect failed: %d %s", rec.Code, rec.Body.String())
	}
	var dec map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &dec); err != nil {
		t.Fatal(err)
	}
	if dec["blocked"] != true {
		t.Fatalf("SQLi payload was not blocked: %+v", dec)
	}

	// Agent lease must NOT mutate WAF endpoints
	if !isAgentLeaseForbidden(http.MethodPost, "/api/v1/waf/config") || !isAgentLeaseForbidden(http.MethodPost, "/api/v1/waf/inspect") {
		t.Fatal("agent lease must be blocked from mutating /api/v1/waf/*")
	}
	if isAgentLeaseForbidden(http.MethodGet, "/api/v1/waf/status") {
		t.Fatal("read agent lease should be allowed to GET /api/v1/waf/status")
	}
}

func TestWAFConfigPersistsAndRestoresAcrossRestart(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "waf", "config.json")
	s1, h1 := newServer("7.0.0", "test-master-token-0123456789abcdef", nil, nil, nil, nil, nil, nil, nil, nil, nil)
	s1.wafConfigPath = cfgPath
	t.Cleanup(func() { _ = s1.StopWAF() })

	saveBody := `{"enabled":true,"listenAddr":"127.0.0.1:0","upstreamUrl":"http://127.0.0.1:8080","mode":"detect","blockScore":90,"maxBodyBytes":2097152,"clientRatePerMinute":120,"clientRateBurst":30,"requestTimeoutSeconds":10}`
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17831/api/v1/waf/config", bytes.NewBufferString(saveBody))
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("Authorization", "Bearer test-master-token-0123456789abcdef")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-VGT-Request-ID", "33333333-3333-4333-8333-333333333333")
	rec := httptest.NewRecorder()
	h1.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("save waf config failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = s1.StopWAF()

	// Fresh server instance restores saved config and binds listener via interface.
	s2, h2 := newServer("7.0.0", "test-master-token-0123456789abcdef", nil, nil, nil, nil, nil, nil, nil, nil, nil)
	s2.wafConfigPath = cfgPath
	lifecycle, ok := h2.(interface {
		StartWAF() error
		StopWAF() error
	})
	if !ok {
		t.Fatal("handler must implement StartWAF/StopWAF lifecycle interface")
	}
	t.Cleanup(func() { _ = lifecycle.StopWAF() })
	if err := lifecycle.StartWAF(); err != nil {
		t.Fatalf("StartWAF restore failed: %v", err)
	}

	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17831/api/v1/waf/status", nil)
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("Authorization", "Bearer test-master-token-0123456789abcdef")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("restored waf status failed: %d %s", rec.Code, rec.Body.String())
	}
	var status map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["enabled"] != true || status["listening"] != true || status["mode"] != "detect" {
		t.Fatalf("restored WAF status mismatch: %+v", status)
	}
	if int(status["blockScore"].(float64)) != 90 || int(status["clientRatePerMinute"].(float64)) != 120 {
		t.Fatalf("restored WAF config bounds mismatch: %+v", status)
	}
}
