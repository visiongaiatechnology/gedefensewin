// STATUS: DIAMANT VGT SUPREME
package localhttp

import (
	"net/http"
	"testing"
	"time"
)

func TestNewClientDefaultsAndDisablesProxyAndRedirects(t *testing.T) {
	client := NewClient(0)
	if client.Timeout != 8*time.Second {
		t.Fatalf("default timeout = %v, want 8s", client.Timeout)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", client.Transport)
	}
	if transport.Proxy != nil {
		t.Fatalf("expected nil Proxy on loopback client")
	}
	if !transport.DisableCompression {
		t.Fatalf("expected DisableCompression=true")
	}
	if client.CheckRedirect == nil {
		t.Fatalf("expected non-nil CheckRedirect")
	}
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/", nil)
	if err := client.CheckRedirect(req, nil); err == nil {
		t.Fatalf("expected redirect to be rejected")
	}

	custom := NewClient(2 * time.Second)
	if custom.Timeout != 2*time.Second {
		t.Fatalf("custom timeout = %v, want 2s", custom.Timeout)
	}
}
