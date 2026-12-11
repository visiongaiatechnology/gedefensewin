// STATUS: PLATIN VGT SUPREME
package kernel

import (
	"testing"
	"time"
)

func TestBootStateAndProtocolValuesArePinned(t *testing.T) {
	// These numeric values are the cross-language ABI shared with VgtShield.sys
	// (Rust). Changing them requires a protocol version bump on both sides.
	pinnedStates := map[BootState]uint32{
		BootStateUninitialized: 0,
		BootStateActive:        1,
		BootStatePassiveBypass: 2,
		BootStateDirty:         3,
		BootStateHealthy:       4,
	}
	for state, want := range pinnedStates {
		if uint32(state) != want {
			t.Fatalf("boot state %v pinned to %d, want %d", state, uint32(state), want)
		}
	}
	pinnedDecisions := map[BootDecision]string{
		BootDecisionRefuse:        "REFUSE",
		BootDecisionActive:        "ACTIVE",
		BootDecisionPassiveBypass: "PASSIVE_BYPASS",
	}
	for decision, want := range pinnedDecisions {
		if got := decision.String(); got != want {
			t.Fatalf("decision %d rendered %q, want %q", uint32(decision), got, want)
		}
	}
	if ProtocolVersion != 1 {
		t.Fatalf("protocol version %d, want 1 (cross-language ABI)", ProtocolVersion)
	}
	if HealthyBootWindow != 60*time.Second {
		t.Fatalf("healthy boot window %v, want 60s", HealthyBootWindow)
	}
	if MaxBootAttempts != 3 {
		t.Fatalf("max boot attempts %d, want 3", MaxBootAttempts)
	}
}

func TestDecideBootModeAntiBrickMatrix(t *testing.T) {
	cases := []struct {
		name  string
		input BootInput
		want  BootDecision
	}{
		{
			name:  "dirty marker forces passive bypass",
			input: BootInput{PreviousMarker: BootStateDirty, ProtocolVersion: ProtocolVersion},
			want:  BootDecisionPassiveBypass,
		},
		{
			name:  "too many attempts forces passive bypass",
			input: BootInput{PreviousMarker: BootStateHealthy, BootAttempts: MaxBootAttempts, ProtocolVersion: ProtocolVersion},
			want:  BootDecisionPassiveBypass,
		},
		{
			name:  "healthy marker allows active callouts",
			input: BootInput{PreviousMarker: BootStateHealthy, BootAttempts: 1, ProtocolVersion: ProtocolVersion},
			want:  BootDecisionActive,
		},
		{
			name:  "active marker allows active callouts",
			input: BootInput{PreviousMarker: BootStateActive, ProtocolVersion: ProtocolVersion},
			want:  BootDecisionActive,
		},
		{
			name:  "first boot is active",
			input: BootInput{PreviousMarker: BootStateUninitialized, ProtocolVersion: ProtocolVersion},
			want:  BootDecisionActive,
		},
		{
			name:  "protocol mismatch forces passive bypass",
			input: BootInput{PreviousMarker: BootStateHealthy, ProtocolVersion: ProtocolVersion + 1},
			want:  BootDecisionPassiveBypass,
		},
		{
			name:  "unknown marker forces passive bypass",
			input: BootInput{PreviousMarker: BootState(99), ProtocolVersion: ProtocolVersion},
			want:  BootDecisionPassiveBypass,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DecideBootMode(tc.input); got != tc.want {
				t.Fatalf("DecideBootMode(%+v)=%s, want %s", tc.input, got, tc.want)
			}
		})
	}
}

func TestHealthyMarkerEligible(t *testing.T) {
	start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	if HealthyMarkerEligible(BootDecisionActive, start, start.Add(HealthyBootWindow-time.Second), false) {
		t.Fatal("healthy marker must not be eligible before the 60s window")
	}
	if !HealthyMarkerEligible(BootDecisionActive, start, start.Add(HealthyBootWindow), false) {
		t.Fatal("healthy marker must be eligible at the 60s boundary")
	}
	if HealthyMarkerEligible(BootDecisionActive, start, start.Add(time.Hour), true) {
		t.Fatal("healthy marker must not be written twice")
	}
	if HealthyMarkerEligible(BootDecisionPassiveBypass, start, start.Add(time.Hour), false) {
		t.Fatal("passive bypass must never ack healthy")
	}
	if HealthyMarkerEligible(BootDecisionActive, time.Time{}, start, false) {
		t.Fatal("zero boot start must be rejected")
	}
	if HealthyMarkerEligible(BootDecisionActive, time.Time{}, time.Time{}, false) {
		t.Fatal("zero times must be rejected")
	}
	if HealthyMarkerEligible(BootDecisionActive, start, start.Add(-time.Second), false) {
		t.Fatal("now before boot start must be rejected")
	}
}

func TestNextMarkerWritesDirtyUntilHealthy(t *testing.T) {
	if got := NextMarker(BootStateUninitialized, false); got != BootStateDirty {
		t.Fatalf("first marker=%v, want Dirty", got)
	}
	if got := NextMarker(BootStateHealthy, false); got != BootStateDirty {
		t.Fatalf("boot start must mark Dirty, got %v", got)
	}
	if got := NextMarker(BootStateDirty, true); got != BootStateHealthy {
		t.Fatalf("healthy ack must write Healthy, got %v", got)
	}
}
