// STATUS: PLATIN VGT SUPREME
//go:build windows

package winapi

import (
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Microsoft-Windows-Threat-Intelligence (ETW-Ti) consumer contract.
//
// ETW-Ti is only delivered to an ELAM-signed, PPL-protected antimalware
// consumer. Without that context EnableTraceEx2 either fails with
// ERROR_ACCESS_DENIED or accepts the subscription while the kernel suppresses
// every record. This file therefore separates three honest states:
//
//	etw_ti_unsupported  provider enable was rejected (no PPL/ELAM context)
//	etw_ti_pending      subscription accepted, no live record observed yet
//	etw_ti_active       subscription accepted and at least one record observed
//
// Only etw_ti_active may ever raise a capability report to LevelFull.

const (
	// ThreatIntelligenceProviderName is the ETW-Ti provider display name.
	ThreatIntelligenceProviderName = "Microsoft-Windows-Threat-Intelligence"

	// ThreatIntelligenceKindAllocVMRemote ... ThreatIntelligenceKindSuspendThread
	// are the normalized event kinds derived from the live keyword masks above.
	ThreatIntelligenceKindAllocVMRemote          = "AllocVmRemote"
	ThreatIntelligenceKindProtectVMRemote        = "ProtectVmRemote"
	ThreatIntelligenceKindMapViewRemote          = "MapViewRemote"
	ThreatIntelligenceKindQueueUserAPCRemote     = "QueueUserApcRemote"
	ThreatIntelligenceKindSetThreadContextRemote = "SetThreadContextRemote"
	ThreatIntelligenceKindWriteVMRemote          = "WriteVmRemote"
	ThreatIntelligenceKindSuspendThread          = "SuspendThread"
	ThreatIntelligenceKindDeviceEvents           = "DeviceEvents"
	ThreatIntelligenceKindDriverEvents           = "DriverEvents"
	ThreatIntelligenceKindUnknown                = "Unknown"

	// ThreatIntelligenceReason* are the bounded capability reasons reported for
	// the ETW-Ti dimension. They are shared by winapi, gief and the app runtime.
	ThreatIntelligenceReasonInactive    = "etw_ti_inactive"
	ThreatIntelligenceReasonUnsupported = "etw_ti_unsupported"
	ThreatIntelligenceReasonPending     = "etw_ti_pending"
	ThreatIntelligenceReasonActive      = "etw_ti_active"

	// threatIntMaxPropertyValue bounds every numeric/boolean property value we
	// accept from the TDH decoder before numeric conversion.
	threatIntMaxPropertyValue = 32
)

// ThreatIntelligenceEvent is a bounded, typed ETW-Ti observation. Numeric
// payload fields are best-effort: the authoritative classification is the live
// keyword bit, payload property names vary by Windows build.
type ThreatIntelligenceEvent struct {
	Kind          string
	Keyword       uint64
	EventID       uint16
	SourcePID     uint32
	SourceTID     uint32
	TargetPID     uint32
	TimestampUTC  time.Time
	IsRemote      bool
	BaseAddress   uint64
	RegionSize    uint64
	ProtectMask   uint64
	AllocateType  uint64
	WriteBytes    uint64
	PayloadParsed bool
}

// IsThreatIntelligenceProvider reports whether guid is the ETW-Ti provider.
func IsThreatIntelligenceProvider(guid syscall.GUID) bool {
	return guid == GUIDThreatIntelligence
}

// ThreatIntelligenceProviderConfig returns the honest default subscription for a
// user-mode antimalware consumer: the seven remote process/thread keywords and
// no DEVICE/DRIVER events, which require a Microsoft-verified PPL caller.
func ThreatIntelligenceProviderConfig() ETWProviderConfig {
	return ETWProviderConfig{
		GUID:            GUIDThreatIntelligence,
		Level:           traceLevelInformation,
		MatchAnyKeyword: ThreatIntKeywordUserModeMask,
	}
}

// ClassifyThreatIntelligenceKeyword maps a live keyword bitmask to exactly one
// normalized kind. When several bits are set the most specific manipulation
// primitive wins so downstream corroboration never double-counts one record.
func ClassifyThreatIntelligenceKeyword(keyword uint64) (string, bool) {
	switch {
	case keyword&ThreatIntKeywordWriteVMRemote != 0:
		return ThreatIntelligenceKindWriteVMRemote, true
	case keyword&ThreatIntKeywordSetThreadContextRemote != 0:
		return ThreatIntelligenceKindSetThreadContextRemote, true
	case keyword&ThreatIntKeywordQueueUserAPCRemote != 0:
		return ThreatIntelligenceKindQueueUserAPCRemote, true
	case keyword&ThreatIntKeywordAllocVMRemote != 0:
		return ThreatIntelligenceKindAllocVMRemote, true
	case keyword&ThreatIntKeywordMapViewRemote != 0:
		return ThreatIntelligenceKindMapViewRemote, true
	case keyword&ThreatIntKeywordProtectVMRemote != 0:
		return ThreatIntelligenceKindProtectVMRemote, true
	case keyword&ThreatIntKeywordSuspendThread != 0:
		return ThreatIntelligenceKindSuspendThread, true
	case keyword&ThreatIntKeywordDeviceEvents != 0:
		return ThreatIntelligenceKindDeviceEvents, true
	case keyword&ThreatIntKeywordDriverEvents != 0:
		return ThreatIntelligenceKindDriverEvents, true
	default:
		return ThreatIntelligenceKindUnknown, false
	}
}

// ParseThreatIntelligenceEvent converts a raw ETW-Ti record into the bounded
// typed projection. It returns false for any other provider so callers cannot
// accidentally feed non-Ti telemetry into the kernel threat path.
func ParseThreatIntelligenceEvent(ev ETWEvent) (ThreatIntelligenceEvent, bool) {
	if !IsThreatIntelligenceProvider(ev.ProviderGUID) {
		return ThreatIntelligenceEvent{}, false
	}
	kind, known := ClassifyThreatIntelligenceKeyword(ev.Keyword)
	if !known {
		kind = ThreatIntelligenceKindUnknown
	}
	out := ThreatIntelligenceEvent{
		Kind:         kind,
		Keyword:      ev.Keyword,
		EventID:      ev.EventID,
		SourcePID:    ev.PID,
		SourceTID:    ev.TID,
		TimestampUTC: ev.TimestampUTC,
		IsRemote:     ThreatIntelligenceKindIsRemoteByKeyword(ev.Keyword),
	}
	if len(ev.Properties) == 0 {
		return out, true
	}
	out.PayloadParsed = true
	out.SourcePID = boundPIDProperty(ev.Properties, out.SourcePID,
		"CallingProcessId", "CallingProcessID", "SourceProcessId")
	out.TargetPID = boundPIDProperty(ev.Properties, 0,
		"TargetProcessId", "TargetProcessID", "TargetProcess")
	out.BaseAddress = boundUint64Property(ev.Properties, "BaseAddress", "BaseAddr")
	out.RegionSize = boundUint64Property(ev.Properties, "RegionSize", "Size")
	out.ProtectMask = boundUint64Property(ev.Properties, "ProtectMask", "ProtectionMask")
	out.AllocateType = boundUint64Property(ev.Properties, "AllocationType")
	out.WriteBytes = boundUint64Property(ev.Properties, "WriteSize", "WriteBytes")
	if raw, ok := boundBoolProperty(ev.Properties, "IsRemote"); ok {
		out.IsRemote = raw
	}
	return out, true
}

// RemoteInjection reports whether the observation is a remote memory/thread
// manipulation primitive that warrants synchronous memory inspection.
func (e ThreatIntelligenceEvent) RemoteInjection() bool {
	if !e.IsRemote {
		return false
	}
	switch e.Kind {
	case ThreatIntelligenceKindAllocVMRemote,
		ThreatIntelligenceKindMapViewRemote,
		ThreatIntelligenceKindProtectVMRemote,
		ThreatIntelligenceKindWriteVMRemote,
		ThreatIntelligenceKindQueueUserAPCRemote,
		ThreatIntelligenceKindSetThreadContextRemote:
		return true
	default:
		return false
	}
}

// KernelTamper reports whether the observation describes a device/driver event
// class that maps onto the kernel-tamper SBC family.
func (e ThreatIntelligenceEvent) KernelTamper() bool {
	return e.Kind == ThreatIntelligenceKindDeviceEvents || e.Kind == ThreatIntelligenceKindDriverEvents
}

// TargetRelevant reports whether the kernel identified a concrete target
// process for this observation.
func (e ThreatIntelligenceEvent) TargetRelevant() bool {
	return e.TargetPID > 4 && e.TargetPID != e.SourcePID
}

// ThreatIntelligenceKindIsRemoteByKeyword is the payload-free fallback used when
// the TDH decoder could not resolve the IsRemote property.
func ThreatIntelligenceKindIsRemoteByKeyword(keyword uint64) bool {
	return keyword&(ThreatIntKeywordAllocVMRemote|
		ThreatIntKeywordProtectVMRemote|
		ThreatIntKeywordMapViewRemote|
		ThreatIntKeywordQueueUserAPCRemote|
		ThreatIntKeywordSetThreadContextRemote|
		ThreatIntKeywordWriteVMRemote|
		ThreatIntKeywordSuspendThread) != 0
}

// ETWThreatIntelligenceStatus is the honest per-dimension ETW-Ti posture.
type ETWThreatIntelligenceStatus struct {
	ProviderConfigured  bool
	SubscriptionEnabled bool
	EventsObserved      uint64
	Confirmed           bool
	Reason              string
}

func boundPIDProperty(props map[string]string, fallback uint32, keys ...string) uint32 {
	for _, key := range keys {
		value, ok := props[key]
		if !ok {
			continue
		}
		parsed, ok := parseBoundedUint64(value)
		if !ok || parsed > 0xFFFFFFFF {
			continue
		}
		return uint32(parsed)
	}
	return fallback
}

func boundUint64Property(props map[string]string, keys ...string) uint64 {
	for _, key := range keys {
		value, ok := props[key]
		if !ok {
			continue
		}
		if parsed, ok := parseBoundedUint64(value); ok {
			return parsed
		}
	}
	return 0
}

func boundBoolProperty(props map[string]string, key string) (bool, bool) {
	value, ok := props[key]
	if !ok {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "1":
		return true, true
	case "false", "0":
		return false, true
	default:
		return false, false
	}
}

func parseBoundedUint64(value string) (uint64, bool) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || len(trimmed) > threatIntMaxPropertyValue {
		return 0, false
	}
	parsed, err := strconv.ParseUint(trimmed, 0, 64)
	if err != nil {
		return 0, false
	}
	return parsed, true
}

// etwProviderLabel returns the fixed display name for a known ETW provider GUID
// so provider-state reporting never depends on dynamic manifest strings.
func etwProviderLabel(guid syscall.GUID) string {
	switch guid {
	case GUIDKernelProcess:
		return "Kernel-Process"
	case GUIDKernelFile:
		return "Kernel-File"
	case GUIDCodeIntegrity:
		return "CodeIntegrity"
	case GUIDDNSClient:
		return "DNS-Client"
	case GUIDWMIActivity:
		return "WMI-Activity"
	case GUIDThreatIntelligence:
		return "Threat-Intelligence"
	default:
		return formatGUID(guid)
	}
}
