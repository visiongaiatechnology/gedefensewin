// STATUS: DIAMANT VGT SUPREME
package gief

import (
	"fmt"
	"strings"
)

const (
	Version = "gief/v1.0"

	LevelFull        = "full"
	LevelPartial     = "partial"
	LevelMinimal     = "minimal"
	LevelUnavailable = "unavailable"

	VisibilityObserved = "OBSERVED"
	VisibilityTemporal = "TEMPORAL"
	VisibilityNone     = "NONE"

	SBCFamilyProvenance  = "SBC-PROV-01"
	SBCFamilyExecution   = "SBC-EXEC-02"
	SBCFamilyKernel      = "SBC-KERNL-03"
	SBCFamilyCredential  = "SBC-CRED-04"
	SBCFamilyC2          = "SBC-C2-05"
	SBCFamilyPersistence = "SBC-PERSIST-06"
	SBCFamilyEvasion     = "SBC-EVASION-07"
	SBCFamilyEvidence    = "SBC-EVID-08"

	MaxStages         = 8
	MaxEvidenceHashes = 8
	MaxExplanations   = 8
	MaxBlindspots     = 8
	MaxTextBytes      = 200
)

var validSBCFamilies = map[string]struct{}{
	SBCFamilyProvenance:  {},
	SBCFamilyExecution:   {},
	SBCFamilyKernel:      {},
	SBCFamilyCredential:  {},
	SBCFamilyC2:          {},
	SBCFamilyPersistence: {},
	SBCFamilyEvasion:     {},
	SBCFamilyEvidence:    {},
}

// Capability declares honest sensor visibility for one finding or posture report.
type Capability struct {
	Level             string `json:"level"`
	Visibility        string `json:"visibility"`
	Degraded          bool   `json:"degraded"`
	Reason            string `json:"reason,omitempty"`
	KernelEnforcement string `json:"kernel_enforcement,omitempty"`
}

// SBCContext attaches multi-family corroboration state without weakening gates.
type SBCContext struct {
	Families        []string `json:"families"`
	DecayedScore    float64  `json:"decayed_score"`
	HalfLifeMinutes int      `json:"half_life_minutes"`
	Corroborations  uint64   `json:"corroborations"`
}

// Envelope mirrors the Linux 6.3.0 GIEF v1.0 schema cleanly on Windows.
type Envelope struct {
	Version            string      `json:"version"`
	Capability         Capability  `json:"capability"`
	CorrelationQuality string      `json:"correlation_quality"`
	SBCFamily          string      `json:"sbc_family"`
	Stages             []string    `json:"stages,omitempty"`
	EvidenceHashes     []string    `json:"evidence_hashes,omitempty"`
	Explanations       []string    `json:"explanations,omitempty"`
	Blindspots         []string    `json:"blindspots,omitempty"`
	SBC                *SBCContext `json:"sbc,omitempty"`
}

// IsValidFamily verifies membership in the closed SBC-01..08 family catalog.
func IsValidFamily(family string) bool {
	_, ok := validSBCFamilies[strings.TrimSpace(family)]
	return ok
}

// MapWindowsSignal maps Windows spyware/MHX/Titan/StyX source identifiers onto
// the closed Linux 6.3.0 SBC family taxonomy.
func MapWindowsSignal(source, ruleID string) string {
	joined := strings.ToUpper(strings.TrimSpace(source) + "|" + strings.TrimSpace(ruleID))
	switch {
	case strings.Contains(joined, "LSASS"), strings.Contains(joined, "CREDENTIAL"), strings.Contains(joined, "DPAPI"):
		return SBCFamilyCredential
	case strings.Contains(joined, "BYOVD"), strings.Contains(joined, "KERNEL"), strings.Contains(joined, "DRIVER"), strings.Contains(joined, "TPM"), strings.Contains(joined, "BOOT"):
		return SBCFamilyKernel
	case strings.Contains(joined, "PERSISTENCE"), strings.Contains(joined, "COM_"), strings.Contains(joined, "WMI"), strings.Contains(joined, "BITS"), strings.Contains(joined, "IFEO"), strings.Contains(joined, "TARRASK"):
		return SBCFamilyPersistence
	case strings.Contains(joined, "AMSI"), strings.Contains(joined, "NTDLL"), strings.Contains(joined, "ETW"), strings.Contains(joined, "EVASION"), strings.Contains(joined, "TAMPER"), strings.Contains(joined, "CAPABILITY"):
		return SBCFamilyEvasion
	case strings.Contains(joined, "STYX"), strings.Contains(joined, "DNS_TUNNEL"), strings.Contains(joined, "BEACON"), strings.Contains(joined, "C2"), strings.Contains(joined, "PCR"):
		return SBCFamilyC2
	case strings.Contains(joined, "LEDGER"), strings.Contains(joined, "WITNESS"), strings.Contains(joined, "EVIDENCE"), strings.Contains(joined, "SEC_CRIT"):
		return SBCFamilyEvidence
	case strings.Contains(joined, "PROVENANCE"), strings.Contains(joined, "AUTH"), strings.Contains(joined, "INSTALL"), strings.Contains(joined, "SIGNED"):
		return SBCFamilyProvenance
	default:
		return SBCFamilyExecution
	}
}

// WindowsTrackACapability constructs an honest Windows Track-A capability
// posture envelope: user-mode + ETW + WFP never claim kernel ETW-Ti coverage
// unless the caller verified a live ETW-Ti subscription.
func WindowsTrackACapability(etwRunning, wfpActive, etwTiSupported bool) Capability {
	return WindowsTrackACapabilityFor(TrackAPosture{
		ETWRunning:               etwRunning,
		WFPActive:                wfpActive,
		ThreatIntelligenceActive: etwTiSupported,
	})
}

// NewEnvelope creates a bounded, validated GIEF v1.0 envelope.
func NewEnvelope(cap Capability, family string, stages, hashes, explanations, blindspots []string, sbcCtx *SBCContext) (Envelope, error) {
	if !IsValidFamily(family) {
		return Envelope{}, fmt.Errorf("invalid SBC family %q", family)
	}
	if cap.Level == "" {
		cap.Level = LevelPartial
	}
	if cap.Visibility == "" {
		cap.Visibility = VisibilityTemporal
	}
	cap.Reason = clampText(cap.Reason)

	return Envelope{
		Version:            Version,
		Capability:         cap,
		CorrelationQuality: cap.Visibility,
		SBCFamily:          family,
		Stages:             clampList(stages, MaxStages),
		EvidenceHashes:     clampList(hashes, MaxEvidenceHashes),
		Explanations:       clampList(explanations, MaxExplanations),
		Blindspots:         clampList(blindspots, MaxBlindspots),
		SBC:                sbcCtx,
	}, nil
}

func clampList(items []string, limit int) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(items), limit))
	for _, raw := range items {
		if len(out) >= limit {
			break
		}
		if s := clampText(raw); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func clampText(s string) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) > MaxTextBytes {
		return trimmed[:MaxTextBytes]
	}
	return trimmed
}
