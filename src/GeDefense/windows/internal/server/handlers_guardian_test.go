// STATUS: DIAMANT VGT SUPREME
package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGuardianHandlersSecurityAndLifecycle(t *testing.T) {
	s := &Server{
		version:     "7.0.0-alpha.1",
		guardianDir: t.TempDir(),
	}
	t.Cleanup(func() {
		if s.guardian != nil {
			s.guardian.Close()
		}
	})

	// 1. Default status is read-only and disabled (zero open listening port).
	rec := httptest.NewRecorder()
	s.guardianStatus(rec, httptest.NewRequest(http.MethodGet, "/api/v1/guardian/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status code = %d, body = %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("expected no-store header, got %q", cc)
	}
	var st struct {
		ReadOnly  bool `json:"read_only"`
		Listening bool `json:"listening"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !st.ReadOnly || st.Listening {
		t.Fatalf("unexpected initial guardian status: %+v", st)
	}

	// 2. Cross-site mutation must be rejected.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/guardian/pair/start", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	s.guardianPairStart(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site pair start = %d, want 403", rec.Code)
	}

	// 3. Unknown config fields rejected (DisallowUnknownFields).
	opAuth := authContext{master: true, client: "master", scopes: scopeAll}
	req = withAuthContext(httptest.NewRequest(http.MethodPost, "/api/v1/guardian/config", bytes.NewBufferString(`{"enabled":false,"bogus":1}`)), opAuth)
	rec = httptest.NewRecorder()
	s.guardianUpdateConfig(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field config = %d, want 400", rec.Code)
	}

	// 4. Pairing start & sanitized attachment download.
	rec = httptest.NewRecorder()
	s.guardianPairStart(rec, withAuthContext(httptest.NewRequest(http.MethodPost, "/api/v1/guardian/pair/start", nil), opAuth))
	if rec.Code != http.StatusOK {
		t.Fatalf("pair start = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"gedefense-windows"`) {
		t.Fatalf("expected gedefense-windows product in pair offer: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	s.guardianPairDownload(rec, withAuthContext(httptest.NewRequest(http.MethodGet, "/api/v1/guardian/pair/download", nil), opAuth))
	if rec.Code != http.StatusOK {
		t.Fatalf("pair download = %d, body = %s", rec.Code, rec.Body.String())
	}
	cd := rec.Header().Get("Content-Disposition")
	if !strings.HasPrefix(cd, `attachment; filename="guardian-pair-`) || !strings.HasSuffix(cd, `.vgtg.json"`) {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}

	// 5. Invalid revoke client ID rejected.
	req = withAuthContext(httptest.NewRequest(http.MethodPost, "/api/v1/guardian/clients/bad/revoke", nil), opAuth)
	req.SetPathValue("id", "../etc/passwd")
	rec = httptest.NewRecorder()
	s.guardianRevokeClient(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid revoke id = %d, want 400", rec.Code)
	}

	// 6. Cancel clears active pairing window.
	rec = httptest.NewRecorder()
	s.guardianPairCancel(rec, withAuthContext(httptest.NewRequest(http.MethodPost, "/api/v1/guardian/pair/cancel", nil), opAuth))
	if rec.Code != http.StatusOK {
		t.Fatalf("pair cancel = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.guardianPairDownload(rec, withAuthContext(httptest.NewRequest(http.MethodGet, "/api/v1/guardian/pair/download", nil), opAuth))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("download after cancel = %d, want 404", rec.Code)
	}
}
