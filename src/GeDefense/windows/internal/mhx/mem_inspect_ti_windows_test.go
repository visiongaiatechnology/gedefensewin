// STATUS: DIAMANT VGT SUPREME
//go:build windows

package mhx

import (
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

func TestThreatIntelligenceInspectionBudgetBounded(t *testing.T) {
	budget := NewThreatIntelligenceInspectionBudget(0)
	if budget.perWindow != defaultThreatIntelligenceInspectionsPerMinute {
		t.Fatalf("default perWindow=%d, want %d", budget.perWindow, defaultThreatIntelligenceInspectionsPerMinute)
	}
	tooLarge := NewThreatIntelligenceInspectionBudget(100000)
	if tooLarge.perWindow != maxThreatIntelligenceInspectionsPerMinute {
		t.Fatalf("clamped perWindow=%d, want %d", tooLarge.perWindow, maxThreatIntelligenceInspectionsPerMinute)
	}
	if (*ThreatIntelligenceInspectionBudget)(nil).Allow(time.Now()) {
		t.Fatal("nil budget must never allow work")
	}

	start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	window := NewThreatIntelligenceInspectionBudget(3)
	for i := 0; i < 3; i++ {
		if !window.Allow(start.Add(time.Duration(i) * time.Second)) {
			t.Fatalf("allow #%d rejected inside window", i)
		}
	}
	if window.Allow(start.Add(4 * time.Second)) {
		t.Fatal("budget must reject the fourth inspection inside one window")
	}
	if !window.Allow(start.Add(threatIntelligenceRateWindow)) {
		t.Fatal("budget must reset in the next window")
	}
	if window.Allow(start.Add(time.Hour)) == false {
		t.Fatal("budget must keep allowing one per fresh window")
	}
}

func TestCorrelateThreatIntelligenceStrictAttribution(t *testing.T) {
	report := MemoryIntegrityReport{Verified: true, PrivateRWXRegions: 1, Signals: []string{"private_rwx=1"}}
	events := []winapi.ThreatIntelligenceEvent{
		{Kind: winapi.ThreatIntelligenceKindWriteVMRemote, TargetPID: 4321, IsRemote: true},
		{Kind: winapi.ThreatIntelligenceKindWriteVMRemote, TargetPID: 4321, IsRemote: true},
		{Kind: winapi.ThreatIntelligenceKindMapViewRemote, TargetPID: 9999, IsRemote: true},
		{Kind: winapi.ThreatIntelligenceKindDeviceEvents, TargetPID: 4321},
		{Kind: winapi.ThreatIntelligenceKindAllocVMRemote, TargetPID: 4321, IsRemote: true},
	}
	merged := CorrelateThreatIntelligence(report, 4321, events)
	if merged.TIInjectionSignals != 3 {
		t.Fatalf("TIInjectionSignals=%d, want 3", merged.TIInjectionSignals)
	}
	if len(merged.Signals) != 3 {
		t.Fatalf("signals=%v, want 3 unique entries", merged.Signals)
	}
	for _, want := range []string{"private_rwx=1", "etwti_remote_injection:WriteVmRemote", "etwti_remote_injection:AllocVmRemote"} {
		found := false
		for _, signal := range merged.Signals {
			if signal == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing signal %q in %v", want, merged.Signals)
		}
	}
}

func TestCorrelateThreatIntelligenceRejectsInvalidTargetsAndCapsSignals(t *testing.T) {
	report := MemoryIntegrityReport{Verified: true}
	if merged := CorrelateThreatIntelligence(report, 4, []winapi.ThreatIntelligenceEvent{{Kind: "WriteVmRemote", TargetPID: 4, IsRemote: true}}); merged.TIInjectionSignals != 0 {
		t.Fatal("system PID 4 must never be attributed")
	}
	if merged := CorrelateThreatIntelligence(report, 0, nil); merged.TIInjectionSignals != 0 {
		t.Fatal("zero target pid must never be attributed")
	}

	existing := make([]string, 0, maxMemoryIntegritySignals)
	for i := 0; i < maxMemoryIntegritySignals; i++ {
		existing = append(existing, "existing_"+string(rune('a'+i)))
	}
	full := MemoryIntegrityReport{Verified: true, Signals: existing}
	merged := CorrelateThreatIntelligence(full, 777, []winapi.ThreatIntelligenceEvent{
		{Kind: "WriteVmRemote", TargetPID: 777, IsRemote: true},
	})
	if len(merged.Signals) != maxMemoryIntegritySignals {
		t.Fatalf("signals len=%d, want hard cap %d", len(merged.Signals), maxMemoryIntegritySignals)
	}
	if merged.TIInjectionSignals != 1 {
		t.Fatalf("TIInjectionSignals=%d, want 1 even when signals are capped", merged.TIInjectionSignals)
	}
}

func TestBoundedThreatIntelligenceKindSanitizesHostileText(t *testing.T) {
	hostile := "WriteVmRemote\r\n\t\x00<script>"
	got := boundedThreatIntelligenceKind(hostile)
	if len(got) > maxThreatIntelligenceKindChars {
		t.Fatalf("sanitized kind too long: %q", got)
	}
	for _, r := range got {
		allowed := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-'
		if !allowed {
			t.Fatalf("sanitized kind contains forbidden rune %q in %q", r, got)
		}
	}
	if boundedThreatIntelligenceKind("   ") != "unknown" {
		t.Fatal("blank kind must degrade to unknown")
	}
}
