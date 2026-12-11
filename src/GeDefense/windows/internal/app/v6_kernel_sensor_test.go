// STATUS: DIAMANT VGT SUPREME
package app

import (
	"context"
	"testing"

	"github.com/visiongaiatechnology/gedefense/windows/internal/gief"
)

func TestGIEFCapabilityReportsMeasuredKernelEnforcement(t *testing.T) {
	runtime := &v6Runtime{}
	if runtime.KernelEnforcement() != "" {
		t.Fatalf("unmeasured runtime reported kernel enforcement %q", runtime.KernelEnforcement())
	}
	if capability := runtime.GIEFCapability(false); capability.KernelEnforcement != gief.KernelEnforcementNone {
		t.Fatalf("unmeasured capability kernel enforcement = %q, want none", capability.KernelEnforcement)
	}

	runtime.mu.Lock()
	runtime.kernelEnforcement = gief.KernelEnforcementSynchronous
	runtime.mu.Unlock()
	if capability := runtime.GIEFCapability(false); capability.KernelEnforcement != gief.KernelEnforcementSynchronous {
		t.Fatalf("measured capability kernel enforcement = %q", capability.KernelEnforcement)
	}

	var nilRuntime *v6Runtime
	if nilRuntime.KernelEnforcement() != gief.KernelEnforcementUserModeOnly {
		t.Fatal("nil runtime did not report the safe user-mode default")
	}
}

func TestKernelCapabilitySensorNeverClaimsUnprovenEnforcement(t *testing.T) {
	runtime := &v6Runtime{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime.refreshKernelCapability(ctx)
	measured := runtime.KernelEnforcement()
	if measured == gief.KernelEnforcementSynchronous {
		t.Fatal("sensor reported synchronous kernel enforcement without a driver status read-back")
	}
}
