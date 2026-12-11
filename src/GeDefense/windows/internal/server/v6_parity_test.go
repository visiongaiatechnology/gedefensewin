// STATUS: DIAMANT VGT SUPREME
package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestV6ParityEndpointsAuthAndValidJSON(t *testing.T) {
	handler := newTestServer(t)

	for _, ep := range []string{
		"/api/v1/gief/capability",
		"/api/v1/xdr/sbc",
		"/api/v1/xdr/permits",
		"/api/v1/xdr/review",
		"/api/v1/chameleon/status",
		"/api/v1/v6/posture",
		"/api/v1/v6/isolation",
		"/api/v1/xdr/sec-crit",
		"/api/v1/xdr/dns-tunnel",
	} {
		// Negative case (VGT-004): unauthenticated loopback requests must be rejected.
		unauthReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17831"+ep, nil)
		unauthReq.Host = "127.0.0.1:17831"
		unauthReq.RemoteAddr = "127.0.0.1:49152"
		unauthRec := httptest.NewRecorder()
		handler.ServeHTTP(unauthRec, unauthReq)
		if unauthRec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s without auth returned %d, want 401", ep, unauthRec.Code)
		}

		// Positive case: master token yields valid JSON.
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17831"+ep, nil)
		req.Host = "127.0.0.1:17831"
		req.RemoteAddr = "127.0.0.1:49152"
		req.Header.Set("Authorization", "Bearer "+testMasterToken)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d (%s)", ep, rec.Code, rec.Body.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("GET %s invalid JSON: %v", ep, err)
		}
	}
}
