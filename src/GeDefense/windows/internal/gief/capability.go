// STATUS: DIAMANT VGT SUPREME
package gief

import "strings"

// Kernel enforcement postures reported by internal/kernel and by the ETW-Ti
// dimension. They are deliberately plain strings so gief stays platform-neutral.
const (
	KernelEnforcementNone          = ""
	KernelEnforcementUserModeOnly  = "USER_MODE_ONLY"
	KernelEnforcementSynchronous   = "KERNEL_SYNCHRONOUS"
	KernelEnforcementPassiveBypass = "KERNEL_PASSIVE_BYPASS"
)

// TrackAPosture is the verified, honest sensor state used to derive the GIEF
// capability envelope. Every bool must come from a confirmed runtime probe; a
// configured-but-unconfirmed sensor must stay false.
type TrackAPosture struct {
	ETWRunning               bool
	WFPActive                bool
	ThreatIntelligenceActive bool
	KernelEnforcement        string
}

// NormalizeKernelEnforcement clamps an external kernel posture string onto the
// closed enum. Unknown values degrade to USER_MODE_ONLY: an unproven kernel
// mode is never reported as synchronous enforcement.
func NormalizeKernelEnforcement(raw string) string {
	switch strings.TrimSpace(raw) {
	case KernelEnforcementSynchronous:
		return KernelEnforcementSynchronous
	case KernelEnforcementPassiveBypass:
		return KernelEnforcementPassiveBypass
	case KernelEnforcementUserModeOnly:
		return KernelEnforcementUserModeOnly
	default:
		return KernelEnforcementNone
	}
}

// WindowsTrackACapabilityFor derives the honest Track-A/B capability envelope.
// LevelFull is returned only when ETW, WFP and a confirmed ETW-Ti subscription
// are all verified at the same time.
func WindowsTrackACapabilityFor(p TrackAPosture) Capability {
	level := LevelPartial
	if !p.ETWRunning && !p.WFPActive {
		level = LevelMinimal
	}
	if p.ThreatIntelligenceActive && p.ETWRunning && p.WFPActive {
		level = LevelFull
	}
	visibility := VisibilityTemporal
	if p.ETWRunning {
		visibility = VisibilityObserved
	}
	reason := ""
	switch {
	case !p.ThreatIntelligenceActive:
		reason = "etw_ti_unsupported"
	case !p.ETWRunning:
		reason = "etw_inactive"
	case !p.WFPActive:
		reason = "wfp_inactive"
	}
	kernelMode := NormalizeKernelEnforcement(p.KernelEnforcement)
	degraded := !p.ETWRunning || kernelMode == KernelEnforcementPassiveBypass
	return Capability{
		Level:             level,
		Visibility:        visibility,
		Degraded:          degraded,
		Reason:            clampText(reason),
		KernelEnforcement: kernelMode,
	}
}
