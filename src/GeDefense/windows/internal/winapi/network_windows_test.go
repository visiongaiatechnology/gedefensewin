// STATUS: DIAMANT VGT SUPREME
//go:build windows

package winapi

import (
	"net"
	"os"
	"testing"
)

func TestTCPTableAllIncludesListenSockets(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	pid := uint32(os.Getpid())

	all, err := TCPTableAll()
	if err != nil {
		t.Fatalf("TCPTableAll: %v", err)
	}
	foundListen := false
	for _, c := range all {
		if c.State == TCPStateListen && c.LocalPort == port && c.PID == pid {
			foundListen = true
			break
		}
	}
	if !foundListen {
		t.Fatalf("TCPTableAll missed LISTEN socket for pid=%d port=%d (total rows=%d)", pid, port, len(all))
	}
}
