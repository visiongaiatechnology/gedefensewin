// STATUS: PLATIN VGT SUPREME
//go:build windows

package winapi

import (
	"fmt"
	"testing"
	"time"
	"unsafe"

	"github.com/visiongaiatechnology/gedefense/windows/internal/gief"
)

func TestThreatIntelligenceProviderIdentity(t *testing.T) {
	if GUIDThreatIntelligence.Data1 != 0xF4E1897C ||
		GUIDThreatIntelligence.Data2 != 0xBB5D ||
		GUIDThreatIntelligence.Data3 != 0x5668 {
		t.Fatalf("unexpected ETW-Ti provider GUID: %s", formatGUID(GUIDThreatIntelligence))
	}
	want := [8]byte{0xF1, 0xD8, 0x04, 0x0F, 0x4D, 0x8D, 0xD3, 0x44}
	if GUIDThreatIntelligence.Data4 != want {
		t.Fatalf("unexpected ETW-Ti Data4: %v", GUIDThreatIntelligence.Data4)
	}
	if !IsThreatIntelligenceProvider(GUIDThreatIntelligence) {
		t.Fatal("IsThreatIntelligenceProvider must accept the TI GUID")
	}
	if IsThreatIntelligenceProvider(GUIDKernelProcess) {
		t.Fatal("IsThreatIntelligenceProvider must reject foreign providers")
	}
}

func TestThreatIntelligenceKeywordClassification(t *testing.T) {
	cases := []struct {
		keyword uint64
		kind    string
	}{
		{ThreatIntKeywordAllocVMRemote, ThreatIntelligenceKindAllocVMRemote},
		{ThreatIntKeywordProtectVMRemote, ThreatIntelligenceKindProtectVMRemote},
		{ThreatIntKeywordMapViewRemote, ThreatIntelligenceKindMapViewRemote},
		{ThreatIntKeywordQueueUserAPCRemote, ThreatIntelligenceKindQueueUserAPCRemote},
		{ThreatIntKeywordSetThreadContextRemote, ThreatIntelligenceKindSetThreadContextRemote},
		{ThreatIntKeywordWriteVMRemote, ThreatIntelligenceKindWriteVMRemote},
		{ThreatIntKeywordSuspendThread, ThreatIntelligenceKindSuspendThread},
		{ThreatIntKeywordDeviceEvents, ThreatIntelligenceKindDeviceEvents},
		{ThreatIntKeywordDriverEvents, ThreatIntelligenceKindDriverEvents},
	}
	for _, tc := range cases {
		kind, ok := ClassifyThreatIntelligenceKeyword(tc.keyword)
		if !ok || kind != tc.kind {
			t.Fatalf("classify 0x%x = (%q,%v), want (%q,true)", tc.keyword, kind, ok, tc.kind)
		}
	}
	if _, ok := ClassifyThreatIntelligenceKeyword(0); ok {
		t.Fatal("zero keyword must not classify")
	}
	if _, ok := ClassifyThreatIntelligenceKeyword(0x2); ok {
		t.Fatal("non-TI keyword bit must not classify")
	}
	// Multi-bit records must not double-count: the most specific primitive wins.
	combined := ThreatIntKeywordWriteVMRemote | ThreatIntKeywordAllocVMRemote
	if kind, ok := ClassifyThreatIntelligenceKeyword(combined); !ok || kind != ThreatIntelligenceKindWriteVMRemote {
		t.Fatalf("multi-bit classification = (%q,%v), want WriteVmRemote", kind, ok)
	}
}

func TestThreatIntelligenceProviderConfigHonest(t *testing.T) {
	cfg := ThreatIntelligenceProviderConfig()
	if cfg.GUID != GUIDThreatIntelligence {
		t.Fatal("provider config uses the wrong GUID")
	}
	if cfg.MatchAnyKeyword != ThreatIntKeywordUserModeMask {
		t.Fatalf("match mask 0x%x, want user-mode mask 0x%x", cfg.MatchAnyKeyword, ThreatIntKeywordUserModeMask)
	}
	for _, bit := range []uint64{
		ThreatIntKeywordAllocVMRemote, ThreatIntKeywordProtectVMRemote,
		ThreatIntKeywordMapViewRemote, ThreatIntKeywordQueueUserAPCRemote,
		ThreatIntKeywordSetThreadContextRemote, ThreatIntKeywordWriteVMRemote,
		ThreatIntKeywordSuspendThread,
	} {
		if cfg.MatchAnyKeyword&bit == 0 {
			t.Fatalf("user-mode mask misses live keyword 0x%x", bit)
		}
	}
	if cfg.MatchAnyKeyword&ThreatIntKeywordOptionalMask != 0 {
		t.Fatal("user-mode subscribe must not request DEVICE/DRIVER events without PPL")
	}
	if ThreatIntKeywordOptionalMask != ThreatIntKeywordDeviceEvents|ThreatIntKeywordDriverEvents {
		t.Fatal("optional mask must be exactly DEVICE_EVENTS|DRIVER_EVENTS")
	}
}

func TestThreatIntelligenceSyntheticRecordClassification(t *testing.T) {
	var rec eventRecord
	rec.EventHeader.ProviderId = GUIDThreatIntelligence
	rec.EventHeader.EventDescriptor.Id = 1
	rec.EventHeader.EventDescriptor.Keyword = ThreatIntKeywordWriteVMRemote
	rec.EventHeader.ProcessId = 1234
	rec.EventHeader.ThreadId = 55
	rec.EventHeader.TimeStamp = filetimeUnixDelta + 5_000_000

	raw := unsafe.Slice((*byte)(unsafe.Pointer(&rec)), unsafe.Sizeof(rec))
	ev, err := parseSyntheticEventRecord(raw)
	if err != nil {
		t.Fatalf("parseSyntheticEventRecord: %v", err)
	}
	if ev.ProviderName != "Threat-Intelligence" || ev.Kind != ThreatIntelligenceKindWriteVMRemote {
		t.Fatalf("unexpected TI classification: %+v", ev)
	}
	if ev.Keyword != ThreatIntKeywordWriteVMRemote {
		t.Fatalf("keyword=%#x, want %#x", ev.Keyword, uint64(ThreatIntKeywordWriteVMRemote))
	}

	parsed, ok := ParseThreatIntelligenceEvent(ev)
	if !ok {
		t.Fatal("ParseThreatIntelligenceEvent rejected a TI record")
	}
	if parsed.SourcePID != 1234 || !parsed.IsRemote {
		t.Fatalf("unexpected parsed TI event: %+v", parsed)
	}

	foreign := ETWEvent{ProviderGUID: GUIDKernelProcess}
	if _, ok := ParseThreatIntelligenceEvent(foreign); ok {
		t.Fatal("non-TI provider must be rejected")
	}
}

func TestParseThreatIntelligenceEventBoundedProperties(t *testing.T) {
	ev := ETWEvent{
		ProviderGUID: GUIDThreatIntelligence,
		Keyword:      ThreatIntKeywordSetThreadContextRemote,
		PID:          100,
		TID:          7,
		Properties: map[string]string{
			"CallingProcessId": "4096",
			"TargetProcessId":  "0x2000",
			"IsRemote":         "true",
			"BaseAddress":      "0x7ff000000000",
			"RegionSize":       "4096",
			"ProtectMask":      "0x40",
			"AllocationType":   "0x3000",
			"WriteSize":        "64",
		},
	}
	parsed, ok := ParseThreatIntelligenceEvent(ev)
	if !ok {
		t.Fatal("expected TI parse")
	}
	if parsed.SourcePID != 4096 || parsed.TargetPID != 0x2000 || !parsed.IsRemote {
		t.Fatalf("unexpected identities: %+v", parsed)
	}
	if parsed.BaseAddress != 0x7ff000000000 || parsed.RegionSize != 4096 ||
		parsed.ProtectMask != 0x40 || parsed.AllocateType != 0x3000 || parsed.WriteBytes != 64 {
		t.Fatalf("unexpected numeric payload: %+v", parsed)
	}
	if !parsed.RemoteInjection() || parsed.KernelTamper() || !parsed.TargetRelevant() {
		t.Fatalf("unexpected classification predicates: %+v", parsed)
	}

	hostile := ETWEvent{
		ProviderGUID: GUIDThreatIntelligence,
		Keyword:      ThreatIntKeywordAllocVMRemote,
		Properties: map[string]string{
			"CallingProcessId": "999999999999999999999999999999999999999",
			"TargetProcessId":  "-5",
			"IsRemote":         "yes-please",
			"BaseAddress":      "0xZZ",
		},
	}
	bounded, ok := ParseThreatIntelligenceEvent(hostile)
	if !ok {
		t.Fatal("expected bounded parse to stay available")
	}
	if bounded.SourcePID != 0 || bounded.TargetPID != 0 || bounded.BaseAddress != 0 {
		t.Fatalf("hostile values must be rejected, got %+v", bounded)
	}
	if !bounded.IsRemote {
		t.Fatal("keyword fallback must still derive remote class without payload")
	}
}

func TestThreatIntelligenceStatusBeforeStartIsHonest(t *testing.T) {
	session, err := NewETWSession(ETWConfig{
		SessionName: fmt.Sprintf("VGT-GeDefense-TiStatus-%d", time.Now().UnixNano()),
		Providers:   []ETWProviderConfig{ThreatIntelligenceProviderConfig()},
	})
	if err != nil {
		t.Fatalf("NewETWSession: %v", err)
	}
	status := session.ThreatIntelligenceStatus()
	if !status.ProviderConfigured {
		t.Fatal("TI provider must be reported as configured")
	}
	if status.SubscriptionEnabled || status.Confirmed || status.EventsObserved != 0 {
		t.Fatalf("unstarted session must not claim a subscription: %+v", status)
	}
	if status.Reason != ThreatIntelligenceReasonInactive {
		t.Fatalf("unstarted reason=%q, want %q", status.Reason, ThreatIntelligenceReasonInactive)
	}
	if err := session.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestThreatIntelligenceKindsMatchGIEFContract(t *testing.T) {
	pairs := []struct {
		winapiKind string
		giefKind   string
	}{
		{ThreatIntelligenceKindAllocVMRemote, gief.TIKindAllocVMRemote},
		{ThreatIntelligenceKindProtectVMRemote, gief.TIKindProtectVMRemote},
		{ThreatIntelligenceKindMapViewRemote, gief.TIKindMapViewRemote},
		{ThreatIntelligenceKindQueueUserAPCRemote, gief.TIKindQueueUserAPCRemote},
		{ThreatIntelligenceKindSetThreadContextRemote, gief.TIKindSetThreadContextRemote},
		{ThreatIntelligenceKindWriteVMRemote, gief.TIKindWriteVMRemote},
		{ThreatIntelligenceKindSuspendThread, gief.TIKindSuspendThread},
		{ThreatIntelligenceKindDeviceEvents, gief.TIKindDeviceEvents},
		{ThreatIntelligenceKindDriverEvents, gief.TIKindDriverEvents},
		{ThreatIntelligenceKindUnknown, gief.TIKindUnknown},
	}
	for _, pair := range pairs {
		if pair.winapiKind != pair.giefKind {
			t.Fatalf("kind drift: winapi=%q gief=%q", pair.winapiKind, pair.giefKind)
		}
		if !gief.ThreatIntelligenceKindKnown(pair.giefKind) {
			t.Fatalf("gief does not know kind %q", pair.giefKind)
		}
		family := gief.ThreatIntelligenceSBCFamily(pair.giefKind, "")
		if !gief.IsValidFamily(family) {
			t.Fatalf("gief family for %q invalid: %q", pair.giefKind, family)
		}
		if weight := gief.ThreatIntelligenceWeight(pair.giefKind); weight < 0 || weight > gief.TIMaxWeight {
			t.Fatalf("gief weight for %q out of bounds: %v", pair.giefKind, weight)
		}
	}
	if gief.ThreatIntelligenceReasonActive != ThreatIntelligenceReasonActive ||
		gief.ThreatIntelligenceReasonUnsupported != ThreatIntelligenceReasonUnsupported {
		t.Fatal("capability reason vocabulary drifted between winapi and gief")
	}
}
