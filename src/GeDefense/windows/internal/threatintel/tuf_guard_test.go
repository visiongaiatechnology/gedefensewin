// STATUS: DIAMANT VGT SUPREME
package threatintel

import (
	"strings"
	"testing"
)

func TestS09ValidateFeedTransitionGuards(t *testing.T) {
	prev := []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5", "6.6.6.6", "7.7.7.7", "8.8.8.8", "9.9.9.9", "10.10.10.10"}

	// Sudden >20% feed wipe must fail closed with TUFReasonDiffBudget.
	wiped := prev[:6]
	if code, err := ValidateFeedTransition(prev, wiped, true); err == nil || code != TUFReasonDiffBudget {
		t.Fatalf("expected diff budget error, got code=%q err=%v", code, err)
	}

	// Poisoning immutable local/system protected target into blocklist must fail.
	if code, err := ValidateFeedTransition(prev, append(append([]string(nil), prev...), "127.0.0.1"), true); err == nil || code != TUFReasonImmutableZone {
		t.Fatalf("expected immutable zone error, got code=%q err=%v", code, err)
	}

	// Global allow wildcard must fail.
	if code, err := ValidateFeedTransition(prev, append(append([]string(nil), prev...), "0.0.0.0/0"), false); err == nil || code != TUFReasonGlobalAllow {
		t.Fatalf("expected global allow error, got code=%q err=%v", code, err)
	}

	// Deeply nested regex bomb must fail.
	bomb := strings.Repeat("(", 15) + "a" + strings.Repeat(")", 15)
	if code, err := ValidateFeedTransition(prev, append(append([]string(nil), prev...), bomb), true); err == nil || code != TUFReasonRegexComplex {
		t.Fatalf("expected regex complexity error, got code=%q err=%v", code, err)
	}

	// Minor clean incremental update passes.
	if code, err := ValidateFeedTransition(prev, append(append([]string(nil), prev...), "11.11.11.11"), true); err != nil || code != TUFReasonOK {
		t.Fatalf("expected clean transition, got code=%q err=%v", code, err)
	}

	// Non-blocking correlation/annotation feeds allow rolling rotation while blocking >85% catastrophic wipeout.
	rollingPrev := make([]string, 25)
	for i := range rollingPrev {
		rollingPrev[i] = "198.51.100." + string(rune('1'+i%9))
		if i >= 9 {
			rollingPrev[i] = "203.0.113." + string(rune('1'+(i-9)%9))
		}
	}
	// Build 25 distinct public indicators.
	for i := range rollingPrev {
		rollingPrev[i] = "45.155." + string([]byte{'0' + byte(i/10), '0' + byte(i%10)}) + ".1"
	}
	if code, err := ValidateFeedTransition(rollingPrev, rollingPrev[:15], false); err != nil || code != TUFReasonOK {
		t.Fatalf("rolling non-blocking rotation rejected: code=%q err=%v", code, err)
	}
	if code, err := ValidateFeedTransition(rollingPrev, rollingPrev[:2], false); err == nil || code != TUFReasonDiffBudget {
		t.Fatalf("catastrophic non-blocking wipe was not rejected: code=%q err=%v", code, err)
	}
}
