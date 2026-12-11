// STATUS: DIAMANT VGT SUPREME
package threatintel

import (
	"fmt"
	"strings"
)

// S09 TUF Semantic Anti-Poisoning Limits aligned with Linux 6.3.0 control/tuf_guard.go.
const (
	TUFS09MaxEntries            = 250000
	TUFS09MaxDeletionPercent    = 20
	tufS09MaxNonBlockDelPercent = 85
	TUFS09RegexMaxLength        = 1024
	TUFS09RegexMaxNesting       = 12
	TUFS09MaxFieldBytes         = 4096

	TUFReasonOK            = "tuf.ok"
	TUFReasonDiffBudget    = "tuf.diff_budget_exceeded"
	TUFReasonImmutableZone = "tuf.immutable_zone"
	TUFReasonGlobalAllow   = "tuf.global_allow"
	TUFReasonFieldBounds   = "tuf.field_bounds"
	TUFReasonRegexComplex  = "tuf.regex_complexity"
)

var globalAllowTokens = map[string]struct{}{
	"0.0.0.0/0": {},
	"::/0":      {},
	"*":         {},
	"any":       {},
	"all":       {},
}

var immutableProtectedTargets = []string{
	"127.0.0.1",
	"::1",
	"localhost",
	`c:\windows\system32`,
	`c:\windows\syswow64`,
	`c:\programdata\vgt\gedefense`,
}

// ValidateFeedTransition enforces S09 semantic anti-poisoning bounds before any
// signed threat/LOLDrivers/indicator generation activates.
func ValidateFeedTransition(previousEntries, nextEntries []string, isBlockFeed bool) (string, error) {
	if len(nextEntries) > TUFS09MaxEntries {
		return TUFReasonFieldBounds, fmt.Errorf("%s: entries %d exceed max %d", TUFReasonFieldBounds, len(nextEntries), TUFS09MaxEntries)
	}

	nextSet := make(map[string]struct{}, len(nextEntries))
	for _, raw := range nextEntries {
		if len(raw) > TUFS09MaxFieldBytes {
			return TUFReasonFieldBounds, fmt.Errorf("%s: entry exceeds %d bytes", TUFReasonFieldBounds, TUFS09MaxFieldBytes)
		}
		trimmed := strings.ToLower(strings.TrimSpace(raw))
		if trimmed == "" {
			continue
		}
		if _, banned := globalAllowTokens[trimmed]; banned {
			return TUFReasonGlobalAllow, fmt.Errorf("%s: global wildcard entry %q forbidden", TUFReasonGlobalAllow, raw)
		}
		if isBlockFeed {
			for _, imm := range immutableProtectedTargets {
				if trimmed == imm || strings.HasPrefix(trimmed, imm+`\`) {
					return TUFReasonImmutableZone, fmt.Errorf("%s: immutable protected zone %q cannot be poisoned into blocklist", TUFReasonImmutableZone, raw)
				}
			}
		}
		if err := checkPatternBudget(trimmed); err != nil {
			return TUFReasonRegexComplex, err
		}
		nextSet[trimmed] = struct{}{}
	}

	maxDeletePercent := TUFS09MaxDeletionPercent
	minBaseline := 10
	if !isBlockFeed {
		// Rolling CORRELATE_ONLY / ANNOTATE_ONLY abuse feeds routinely rotate >20%
		// between sync intervals without affecting WFP blocking; guard against
		// catastrophic wipeout while avoiding false stale degradations.
		maxDeletePercent = tufS09MaxNonBlockDelPercent
		minBaseline = 20
	}
	if len(previousEntries) >= minBaseline {
		deleted := 0
		for _, prev := range previousEntries {
			key := strings.ToLower(strings.TrimSpace(prev))
			if key == "" {
				continue
			}
			if _, stillPresent := nextSet[key]; !stillPresent {
				deleted++
			}
		}
		if deleted*100 > len(previousEntries)*maxDeletePercent {
			return TUFReasonDiffBudget, fmt.Errorf("%s: %d/%d entries deleted (> %d%%)", TUFReasonDiffBudget, deleted, len(previousEntries), maxDeletePercent)
		}
	}
	return TUFReasonOK, nil
}

func checkPatternBudget(pattern string) error {
	if len(pattern) > TUFS09RegexMaxLength {
		return fmt.Errorf("%s: pattern exceeds %d bytes", TUFReasonRegexComplex, TUFS09RegexMaxLength)
	}
	depth := 0
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '(':
			depth++
			if depth > TUFS09RegexMaxNesting {
				return fmt.Errorf("%s: regex nesting exceeds %d", TUFReasonRegexComplex, TUFS09RegexMaxNesting)
			}
		case ')':
			if depth > 0 {
				depth--
			}
		}
	}
	return nil
}
