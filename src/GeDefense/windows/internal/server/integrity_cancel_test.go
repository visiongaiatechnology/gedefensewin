// STATUS: DIAMANT VGT SUPREME
package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/visiongaiatechnology/gedefense/windows/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/windows/internal/hardening"
	"github.com/visiongaiatechnology/gedefense/windows/internal/integrity"
)

func TestIntegrityCancelEndpointStopsRunningScan(t *testing.T) {
	dir := t.TempDir()
	ledger, err := evidence.Open(filepath.Join(dir, "evidence.jsonl"), filepath.Join(dir, "evidence.key"))
	if err != nil {
		t.Fatal(err)
	}
	integ := &fixedIntegrity{status: integrity.Status{Enabled: true, Running: true, State: "SCANNING"}}
	handler := New("test", "01234567890123456789012345678901", fixedEngine{result: hardening.Result{Defender: true}}, fixedAudit{}, fixedXDR{}, &fixedMHX{}, integ, ledger)

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17831/api/v1/integrity/cancel", nil)
	req.Host = "127.0.0.1:17831"
	req.RemoteAddr = "127.0.0.1:49152"
	req.Header.Set("Authorization", "Bearer 01234567890123456789012345678901")
	req.Header.Set("X-VGT-Request-ID", "aaaaaaaa-bbbb-cccc-dddd-111111111111")
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var got struct {
		integrity.Status
		Cancelled bool `json:"cancelled"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Cancelled || got.Running || got.State != "CANCELLED" {
		t.Fatalf("unexpected cancel response: %+v", got)
	}

	// Second cancel must return cleanly with cancelled=false.
	req2 := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17831/api/v1/integrity/cancel", nil)
	req2.Host = "127.0.0.1:17831"
	req2.RemoteAddr = "127.0.0.1:49152"
	req2.Header.Set("Authorization", "Bearer 01234567890123456789012345678901")
	req2.Header.Set("X-VGT-Request-ID", "aaaaaaaa-bbbb-cccc-dddd-222222222222")
	resp2 := httptest.NewRecorder()
	handler.ServeHTTP(resp2, req2)
	if resp2.Code != http.StatusOK {
		t.Fatalf("expected 200 on idempotent second cancel, got %d", resp2.Code)
	}
	var got2 struct {
		Cancelled bool `json:"cancelled"`
	}
	if err := json.Unmarshal(resp2.Body.Bytes(), &got2); err != nil {
		t.Fatal(err)
	}
	if got2.Cancelled {
		t.Fatal("second cancel must report cancelled=false")
	}
}
