// STATUS: DIAMANT VGT SUPREME
//go:build windows

package winapi

import (
	"testing"
	"unsafe"
)

func TestWTSInfoExStructLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 8 {
		var sample wtsInfoExW
		if got := unsafe.Offsetof(sample.Data); got != 8 {
			t.Fatalf("wtsInfoExW.Data offset = %d, want 8", got)
		}
		if got := unsafe.Offsetof(sample.Data.SessionFlags); got != 8 {
			t.Fatalf("wtsInfoExLevel1W.SessionFlags offset = %d, want 8", got)
		}
		if got := unsafe.Offsetof(sample.Data.LogonTime); got != 160 {
			t.Fatalf("wtsInfoExLevel1W.LogonTime offset = %d, want 160", got)
		}
	}
}

func TestParseWTSSessionFlags(t *testing.T) {
	if locked, state := parseWTSSessionFlags(wtsSessionStateLock); !locked || state != WorkstationStateLocked {
		t.Fatalf("lock flag -> (%v, %q), want (true, LOCKED)", locked, state)
	}
	if locked, state := parseWTSSessionFlags(wtsSessionStateUnlock); locked || state != WorkstationStateUnlocked {
		t.Fatalf("unlock flag -> (%v, %q), want (false, UNLOCKED)", locked, state)
	}
	if locked, state := parseWTSSessionFlags(wtsSessionStateUnknown); locked || state != WorkstationStateUnavailable {
		t.Fatalf("unknown flag -> (%v, %q), want (false, UNAVAILABLE)", locked, state)
	}
}

func TestWorkstationLockStateLiveProbe(t *testing.T) {
	_, state, err := WorkstationLockState()
	if state == "" {
		t.Fatalf("expected bounded state string, err=%v", err)
	}
	if state != WorkstationStateLocked && state != WorkstationStateUnlocked && state != WorkstationStateUnavailable {
		t.Fatalf("unexpected state %q", state)
	}
}
