// STATUS: DIAMANT VGT SUPREME
package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAgentLeaseCannotModifyGuardianPairingOrConfig(t *testing.T) {
	srv := &Server{}
	reqCtx := authContext{agentLease: true, agentLeaseID: "0123456789abcdef", client: "agent:antigravity", scopes: scopeRead | scopePolicy}
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		path    string
	}{
		{"config", srv.guardianUpdateConfig, "/api/v1/guardian/config"},
		{"pair_start", srv.guardianPairStart, "/api/v1/guardian/pair/start"},
		{"pair_download", srv.guardianPairDownload, "/api/v1/guardian/pair/download"},
		{"pair_cancel", srv.guardianPairCancel, "/api/v1/guardian/pair/cancel"},
		{"revoke_client", srv.guardianRevokeClient, "/api/v1/guardian/clients/abc123/revoke"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17831"+tc.path, bytes.NewBufferString(`{}`))
			req.Host = "127.0.0.1:17831"
			req.RemoteAddr = "127.0.0.1:50000"
			req.Header.Set("Content-Type", "application/json")
			req = withAuthContext(req, reqCtx)
			rr := httptest.NewRecorder()
			tc.handler(rr, req)
			if rr.Code != http.StatusForbidden {
				t.Fatalf("%s allowed agent lease: status=%d body=%s", tc.name, rr.Code, rr.Body.String())
			}
		})
	}
}
