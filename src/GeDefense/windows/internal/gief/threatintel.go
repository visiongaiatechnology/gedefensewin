// STATUS: DIAMANT VGT SUPREME
package gief

import (
	"strings"
)

// Threat-Intelligence event kind catalog.
//
// These literals are the bounded, normalized kinds emitted by
// internal/winapi.ThreatIntelligenceKind*. The contract is asserted by
// internal/winapi/etw_threatint_windows_test.go so the two packages can never
// silently drift apart while staying dependency-free in this direction.
const (
	TIKindAllocVMRemote          = "AllocVmRemote"
	TIKindProtectVMRemote        = "ProtectVmRemote"
	TIKindMapViewRemote          = "MapViewRemote"
	TIKindQueueUserAPCRemote     = "QueueUserApcRemote"
	TIKindSetThreadContextRemote = "SetThreadContextRemote"
	TIKindWriteVMRemote          = "WriteVmRemote"
	TIKindSuspendThread          = "SuspendThread"
	TIKindDeviceEvents           = "DeviceEvents"
	TIKindDriverEvents           = "DriverEvents"
	TIKindUnknown                = "Unknown"

	// ThreatIntelligenceReason* mirror the bounded ETW-Ti capability reasons
	// reported by internal/winapi. The winapi test asserts vocabulary equality.
	ThreatIntelligenceReasonInactive    = "etw_ti_inactive"
	ThreatIntelligenceReasonUnsupported = "etw_ti_unsupported"
	ThreatIntelligenceReasonPending     = "etw_ti_pending"
	ThreatIntelligenceReasonActive      = "etw_ti_active"

	// Bounded corroboration weights for ETW-Ti observations. Kernel
	// remote-write/thread-context primitives are the strongest user-mode
	// reachable signals; a pure protection change is weaker.
	TIMaxWeight = 1.30
)

// ThreatIntelligenceKindKnown reports whether kind is a catalog member.
func ThreatIntelligenceKindKnown(kind string) bool {
	_, ok := threatIntelligenceWeights[strings.TrimSpace(kind)]
	return ok
}

var threatIntelligenceWeights = map[string]float64{
	TIKindWriteVMRemote:          1.30,
	TIKindSetThreadContextRemote: 1.25,
	TIKindQueueUserAPCRemote:     1.20,
	TIKindAllocVMRemote:          1.15,
	TIKindMapViewRemote:          1.15,
	TIKindProtectVMRemote:        1.00,
	TIKindSuspendThread:          0.90,
	TIKindDeviceEvents:           1.25,
	TIKindDriverEvents:           1.25,
	TIKindUnknown:                0,
}

// ThreatIntelligenceWeight returns the bounded SBC observation weight for a
// normalized ETW-Ti kind. Unknown kinds return 0 so callers must skip them.
func ThreatIntelligenceWeight(kind string) float64 {
	weight, ok := threatIntelligenceWeights[strings.TrimSpace(kind)]
	if !ok || weight <= 0 || weight > TIMaxWeight {
		return 0
	}
	return weight
}

// ThreatIntelligenceKindIsRemoteInjection reports whether kind is a remote
// memory/thread manipulation primitive.
func ThreatIntelligenceKindIsRemoteInjection(kind string) bool {
	switch strings.TrimSpace(kind) {
	case TIKindAllocVMRemote, TIKindMapViewRemote, TIKindProtectVMRemote,
		TIKindWriteVMRemote, TIKindQueueUserAPCRemote, TIKindSetThreadContextRemote:
		return true
	default:
		return false
	}
}

// ThreatIntelligenceSBCFamily maps one normalized ETW-Ti kind onto the closed
// SBC family catalog. The target image path is optional; remote writes against
// lsass.exe are credential-access evidence, everything else follows the
// primitive class.
func ThreatIntelligenceSBCFamily(kind, targetImagePath string) string {
	normalized := strings.TrimSpace(kind)
	if !ThreatIntelligenceKindKnown(normalized) {
		return SBCFamilyExecution
	}
	if normalized == TIKindDeviceEvents || normalized == TIKindDriverEvents {
		return SBCFamilyKernel
	}
	if isCredentialImage(strings.TrimSpace(targetImagePath)) {
		return SBCFamilyCredential
	}
	switch normalized {
	case TIKindProtectVMRemote, TIKindSuspendThread:
		return SBCFamilyEvasion
	default:
		return SBCFamilyExecution
	}
}

// isCredentialImage recognizes the credential stores an ETW-Ti remote-write
// primitive would target. Bounded suffix matching only, no path parsing.
func isCredentialImage(raw string) bool {
	if raw == "" || len(raw) > MaxTextBytes {
		return false
	}
	lower := strings.ToLower(raw)
	for _, marker := range []string{`\lsass.exe`, `/lsass.exe`, `\dpapisrv.dll`, `/dpapisrv.dll`} {
		if strings.HasSuffix(lower, marker) {
			return true
		}
	}
	return false
}
