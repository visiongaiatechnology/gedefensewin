// STATUS: DIAMANT VGT SUPREME
//go:build windows

package winapi

import (
	"testing"
)

func TestRawInputListenersAndCaptureAffinityGuards(t *testing.T) {
	listeners, err := EnumerateRawInputListeners()
	if err != nil {
		t.Fatalf("EnumerateRawInputListeners failed: %v", err)
	}
	_ = listeners
	if err := ProtectWindowFromCapture(0); err != nil {
		t.Fatalf("zero hwnd guard failed: %v", err)
	}
	if protected, err := WindowCaptureProtected(0); err != nil || protected {
		t.Fatalf("zero hwnd affinity guard failed: protected=%v err=%v", protected, err)
	}
}
