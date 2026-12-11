// STATUS: PLATIN VGT SUPREME
//go:build windows

package kernel

import (
	"context"
	"errors"
	"testing"
)

func TestCapabilityProbeWithoutDriverIsHonest(t *testing.T) {
	cap, err := Capability(context.Background())
	if err != nil {
		t.Fatalf("Capability: %v", err)
	}
	if cap.Mode == ModeKernelSynchronous {
		if !cap.CommunicationReady || !cap.Active() {
			t.Fatalf("synchronous claim without readiness: %+v", cap)
		}
		t.Logf("VgtShield.sys is present and communication-ready in this environment: %+v", cap)
		return
	}
	if cap.Mode != ModeUserModeOnly {
		t.Skipf("driver present but not enforcing (honest passive mode): %+v", cap)
	}
	if cap.Reason != ReasonDriverAbsent {
		t.Fatalf("absent driver reason=%q, want %q", cap.Reason, ReasonDriverAbsent)
	}
	if cap.Active() || cap.Enforcing() {
		t.Fatalf("absent driver must never report active enforcement: %+v", cap)
	}
}

func TestCapabilityProbeRejectsNilAndCancelledContext(t *testing.T) {
	if _, err := Capability(nil); !errors.Is(err, ErrContextRequired) {
		t.Fatalf("nil context must return ErrContextRequired, got %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Capability(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context must be propagated, got %v", err)
	}
}
