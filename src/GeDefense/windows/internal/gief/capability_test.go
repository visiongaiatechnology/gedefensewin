// STATUS: DIAMANT VGT SUPREME
package gief

import "testing"

func TestWindowsTrackACapabilityHonestETWTiGating(t *testing.T) {
	cases := []struct {
		name           string
		posture        TrackAPosture
		wantLevel      string
		wantReason     string
		wantVisibility string
		wantDegraded   bool
		wantKernelMode string
	}{
		{
			name:           "no sensors at all",
			posture:        TrackAPosture{},
			wantLevel:      LevelMinimal,
			wantReason:     "etw_ti_unsupported",
			wantVisibility: VisibilityTemporal,
			wantDegraded:   true,
		},
		{
			name:           "etw and wfp without confirmed ti",
			posture:        TrackAPosture{ETWRunning: true, WFPActive: true},
			wantLevel:      LevelPartial,
			wantReason:     "etw_ti_unsupported",
			wantVisibility: VisibilityObserved,
		},
		{
			name:           "ti confirmed but etw not running is impossible state",
			posture:        TrackAPosture{ThreatIntelligenceActive: true, WFPActive: true},
			wantLevel:      LevelPartial,
			wantReason:     "etw_inactive",
			wantVisibility: VisibilityTemporal,
			wantDegraded:   true,
		},
		{
			name:           "ti confirmed but wfp inactive",
			posture:        TrackAPosture{ETWRunning: true, ThreatIntelligenceActive: true},
			wantLevel:      LevelPartial,
			wantReason:     "wfp_inactive",
			wantVisibility: VisibilityObserved,
		},
		{
			name: "full posture with confirmed ti and synchronous kernel",
			posture: TrackAPosture{
				ETWRunning:               true,
				WFPActive:                true,
				ThreatIntelligenceActive: true,
				KernelEnforcement:        KernelEnforcementSynchronous,
			},
			wantLevel:      LevelFull,
			wantReason:     "",
			wantVisibility: VisibilityObserved,
			wantKernelMode: KernelEnforcementSynchronous,
		},
		{
			name: "driver passive bypass never counts as full",
			posture: TrackAPosture{
				ETWRunning:               true,
				WFPActive:                true,
				ThreatIntelligenceActive: true,
				KernelEnforcement:        KernelEnforcementPassiveBypass,
			},
			wantLevel:      LevelFull,
			wantReason:     "",
			wantVisibility: VisibilityObserved,
			wantDegraded:   true,
			wantKernelMode: KernelEnforcementPassiveBypass,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := WindowsTrackACapabilityFor(tc.posture)
			if got.Level != tc.wantLevel || got.Reason != tc.wantReason || got.Visibility != tc.wantVisibility {
				t.Fatalf("capability=%+v, want level=%q reason=%q visibility=%q", got, tc.wantLevel, tc.wantReason, tc.wantVisibility)
			}
			if got.Degraded != tc.wantDegraded {
				t.Fatalf("degraded=%v, want %v (%+v)", got.Degraded, tc.wantDegraded, got)
			}
			if got.KernelEnforcement != tc.wantKernelMode {
				t.Fatalf("kernelEnforcement=%q, want %q", got.KernelEnforcement, tc.wantKernelMode)
			}
		})
	}
}

func TestWindowsTrackACapabilityBackwardCompatibleWrapper(t *testing.T) {
	cap := WindowsTrackACapability(true, false, false)
	if cap.Level != LevelPartial || cap.Reason != "etw_ti_unsupported" {
		t.Fatalf("unexpected legacy capability: %+v", cap)
	}
	minimal := WindowsTrackACapability(false, false, false)
	if minimal.Level != LevelMinimal || minimal.Reason != "etw_ti_unsupported" {
		t.Fatalf("unexpected minimal capability: %+v", minimal)
	}
	full := WindowsTrackACapability(true, true, true)
	if full.Level != LevelFull || full.Reason != "" {
		t.Fatalf("unexpected full capability: %+v", full)
	}
}

func TestNormalizeKernelEnforcementRejectsUnknownClaims(t *testing.T) {
	cases := map[string]string{
		"":                       KernelEnforcementNone,
		"KERNEL_SYNCHRONOUS":     KernelEnforcementSynchronous,
		" KERNEL_PASSIVE_BYPASS": KernelEnforcementPassiveBypass,
		"USER_MODE_ONLY":         KernelEnforcementUserModeOnly,
		"KERNEL_FULL_TRUST":      KernelEnforcementNone,
	}
	for raw, want := range cases {
		if got := NormalizeKernelEnforcement(raw); got != want {
			t.Fatalf("NormalizeKernelEnforcement(%q)=%q, want %q", raw, got, want)
		}
	}
}

func TestThreatIntelligenceKindCatalog(t *testing.T) {
	kinds := []string{
		TIKindAllocVMRemote, TIKindProtectVMRemote, TIKindMapViewRemote,
		TIKindQueueUserAPCRemote, TIKindSetThreadContextRemote, TIKindWriteVMRemote,
		TIKindSuspendThread, TIKindDeviceEvents, TIKindDriverEvents, TIKindUnknown,
	}
	for _, kind := range kinds {
		if !ThreatIntelligenceKindKnown(kind) {
			t.Fatalf("kind %q not known", kind)
		}
		if family := ThreatIntelligenceSBCFamily(kind, ""); !IsValidFamily(family) {
			t.Fatalf("kind %q produced invalid family %q", kind, family)
		}
	}
	if ThreatIntelligenceKindKnown("RemoteThreadInjection") {
		t.Fatal("unexpected unknown kind accepted")
	}
	if w := ThreatIntelligenceWeight("bogus"); w != 0 {
		t.Fatalf("bogus kind weight=%v, want 0", w)
	}
	if w := ThreatIntelligenceWeight(TIKindWriteVMRemote); w <= 0 || w > TIMaxWeight {
		t.Fatalf("write-vm weight %v out of bounds", w)
	}
}

func TestThreatIntelligenceFamilyMapping(t *testing.T) {
	cases := []struct {
		kind   string
		target string
		want   string
	}{
		{TIKindWriteVMRemote, "", SBCFamilyExecution},
		{TIKindMapViewRemote, `C:\Windows\System32\notepad.exe`, SBCFamilyExecution},
		{TIKindWriteVMRemote, `C:\Windows\System32\lsass.exe`, SBCFamilyCredential},
		{TIKindWriteVMRemote, `c:\windows\system32\LSASS.EXE`, SBCFamilyCredential},
		{TIKindProtectVMRemote, "", SBCFamilyEvasion},
		{TIKindSuspendThread, "", SBCFamilyEvasion},
		{TIKindDeviceEvents, "", SBCFamilyKernel},
		{TIKindDriverEvents, "", SBCFamilyKernel},
		{"bogus", "", SBCFamilyExecution},
	}
	for _, tc := range cases {
		if got := ThreatIntelligenceSBCFamily(tc.kind, tc.target); got != tc.want {
			t.Fatalf("family(%q,%q)=%q, want %q", tc.kind, tc.target, got, tc.want)
		}
	}
	if !ThreatIntelligenceKindIsRemoteInjection(TIKindWriteVMRemote) {
		t.Fatal("write-vm must be a remote injection primitive")
	}
	if ThreatIntelligenceKindIsRemoteInjection(TIKindDeviceEvents) {
		t.Fatal("device events must not be a remote injection primitive")
	}
}
