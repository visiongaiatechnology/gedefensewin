// STATUS: PLATIN VGT SUPREME
package kernel

import (
	"testing"

	"github.com/visiongaiatechnology/gedefense/windows/internal/gief"
)

// TestEnforcementVocabularyMatchesGIEF pins the kernel<->GIEF string contract.
// gief must stay platform-neutral, so the two packages share the vocabulary by
// value; this test fails if either side drifts.
func TestEnforcementVocabularyMatchesGIEF(t *testing.T) {
	cases := map[Mode]string{
		ModeUserModeOnly:        gief.KernelEnforcementUserModeOnly,
		ModeKernelSynchronous:   gief.KernelEnforcementSynchronous,
		ModeKernelPassiveBypass: gief.KernelEnforcementPassiveBypass,
	}
	for mode, want := range cases {
		if string(mode) != want {
			t.Fatalf("kernel mode %q != gief enforcement %q", mode, want)
		}
		if normalized := gief.NormalizeKernelEnforcement(string(mode)); normalized != want {
			t.Fatalf("gief rejected kernel mode %q (got %q)", mode, normalized)
		}
	}
}

// TestCapabilityMapsToGIEFPosture verifies that an honest kernel capability can
// never raise a GIEF level beyond what the verified mode allows.
func TestCapabilityMapsToGIEFPosture(t *testing.T) {
	active := Posture{Mode: ModeKernelSynchronous, DriverLoaded: true, CommunicationReady: true}
	if !active.Active() || !active.Enforcing() {
		t.Fatalf("expected verified active posture: %+v", active)
	}
	posture := gief.TrackAPosture{
		ETWRunning:               true,
		WFPActive:                true,
		ThreatIntelligenceActive: false,
		KernelEnforcement:        string(active.Mode),
	}
	capability := gief.WindowsTrackACapabilityFor(posture)
	if capability.Level == gief.LevelFull {
		t.Fatalf("kernel enforcement without confirmed ETW-Ti must not reach full: %+v", capability)
	}
	if capability.KernelEnforcement != gief.KernelEnforcementSynchronous {
		t.Fatalf("kernel enforcement not surfaced: %+v", capability)
	}

	bypass := Posture{Mode: ModeKernelPassiveBypass, DriverLoaded: true, CommunicationReady: true}
	bypassCapability := gief.WindowsTrackACapabilityFor(gief.TrackAPosture{
		ETWRunning:               true,
		WFPActive:                true,
		ThreatIntelligenceActive: true,
		KernelEnforcement:        string(bypass.Mode),
	})
	if !bypassCapability.Degraded {
		t.Fatalf("passive bypass must degrade the capability: %+v", bypassCapability)
	}
	if bypass.Active() || bypass.Enforcing() {
		t.Fatalf("passive bypass must never enforce: %+v", bypass)
	}
}
