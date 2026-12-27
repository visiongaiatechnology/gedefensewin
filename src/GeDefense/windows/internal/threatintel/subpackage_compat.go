// STATUS: DIAMANT VGT SUPREME
package threatintel

import "github.com/visiongaiatechnology/gedefense/windows/internal/threatintel/tuf"

// Re-exports for zero-churn V7 modularization (W3-S1).
const (
	TUFS09MaxEntries         = tuf.TUFS09MaxEntries
	TUFS09MaxDeletionPercent = tuf.TUFS09MaxDeletionPercent
	TUFS09RegexMaxLength     = tuf.TUFS09RegexMaxLength
	TUFS09RegexMaxNesting    = tuf.TUFS09RegexMaxNesting
	TUFS09MaxFieldBytes      = tuf.TUFS09MaxFieldBytes
	TUFReasonOK              = tuf.TUFReasonOK
	TUFReasonDiffBudget      = tuf.TUFReasonDiffBudget
	TUFReasonImmutableZone   = tuf.TUFReasonImmutableZone
	TUFReasonGlobalAllow     = tuf.TUFReasonGlobalAllow
	TUFReasonFieldBounds     = tuf.TUFReasonFieldBounds
	TUFReasonRegexComplex    = tuf.TUFReasonRegexComplex
)

func ValidateFeedTransition(previousEntries, nextEntries []string, isAllowlist bool) (string, error) {
	return tuf.ValidateFeedTransition(previousEntries, nextEntries, isAllowlist)
}
