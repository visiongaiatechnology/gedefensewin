// STATUS: DIAMANT VGT SUPREME
package app

import (
	"strings"

	"github.com/visiongaiatechnology/gedefense/windows/internal/chameleon"
	"github.com/visiongaiatechnology/gedefense/windows/internal/gief"
	"github.com/visiongaiatechnology/gedefense/windows/internal/permits"
	"github.com/visiongaiatechnology/gedefense/windows/internal/sbc"
	"github.com/visiongaiatechnology/gedefense/windows/internal/spyware"
)

// GIEFCapability returns the honest Track-A/B capability posture aligned with
// Linux 6.3.0 gief/v1.0. LevelFull is only reachable after the ETW session
// confirmed a live Microsoft-Windows-Threat-Intelligence subscription; a
// configured-but-unconfirmed provider stays OBSERVED/partial.
func (r *v6Runtime) GIEFCapability(wfpActive bool) gief.Capability {
	if r == nil {
		return gief.WindowsTrackACapabilityFor(gief.TrackAPosture{})
	}
	tiActive, _ := r.ThreatIntelligenceState()
	return gief.WindowsTrackACapabilityFor(gief.TrackAPosture{
		ETWRunning:               r.ETWRunning(),
		WFPActive:                wfpActive,
		ThreatIntelligenceActive: tiActive,
		KernelEnforcement:        r.KernelEnforcement(),
	})
}

// ThreatIntelligenceState reports the last confirmed ETW-Ti posture. The false
// default is deliberate: capability is never raised from configuration alone.
func (r *v6Runtime) ThreatIntelligenceState() (bool, string) {
	if r == nil {
		return false, gief.ThreatIntelligenceReasonInactive
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.etwTiActive, r.etwTiReason
}

// ObserveFindingIntoSBC correlates a recorded spyware/telemetry finding into
// sbc/fusion/v1 and enqueues non-suppressed medium/high items for PermitV1 review.
func (r *v6Runtime) ObserveFindingIntoSBC(f spyware.Finding) (gief.SBCContext, bool) {
	if r == nil || r.sbcFusion == nil {
		return gief.SBCContext{}, false
	}
	if r.secCrit != nil && (f.Severity == spyware.SeverityCritical || f.Severity == spyware.SeverityHigh) {
		r.secCrit.recordCritical(f.ID)
	}
	entity := strings.TrimSpace(extractSpywareTargetPath(f))
	if entity == "" {
		entity = strings.TrimSpace(f.Asset)
	}
	family := gief.MapWindowsSignal(string(f.Source), f.DedupeKey+"|"+f.Title)
	weight := 0.85
	if f.Severity == spyware.SeverityCritical {
		weight = 1.25
	} else if f.Severity == spyware.SeverityMedium {
		weight = 0.6
	}
	ctx, multi := r.sbcFusion.Observe(entity, family, weight)

	if r.permitBroker != nil && (f.Severity == spyware.SeverityMedium || f.Severity == spyware.SeverityHigh) {
		r.permitBroker.AddReview(permits.ReviewItem{
			ID:       f.ID,
			RuleID:   family,
			Category: string(f.Source),
			Path:     entity,
			Summary:  boundedV6ReasonText(f.Title + ": " + f.Detail),
		})
	}
	return ctx, multi
}

func (r *v6Runtime) SBCReport() sbc.Report {
	if r == nil || r.sbcFusion == nil {
		return sbc.NewFusionEngine(sbc.DefaultHalfLifeMin).SnapshotReport()
	}
	return r.sbcFusion.SnapshotReport()
}

func (r *v6Runtime) Permits() []permits.PermitV1 {
	if r == nil || r.permitBroker == nil {
		return []permits.PermitV1{}
	}
	out := r.permitBroker.Permits()
	if out == nil {
		return []permits.PermitV1{}
	}
	return out
}

func (r *v6Runtime) IssuePermit(p permits.PermitV1) (permits.PermitV1, error) {
	if r == nil || r.permitBroker == nil {
		return permits.PermitV1{}, nil
	}
	issued, err := r.permitBroker.Issue(p)
	if err == nil && r.ledger != nil {
		_ = r.ledger.Append("xdr.permit.issued", issued.PermitID, issued.TrustLevel)
	}
	return issued, err
}

func (r *v6Runtime) RevokePermit(id string) bool {
	if r == nil || r.permitBroker == nil {
		return false
	}
	ok := r.permitBroker.Revoke(id)
	if ok && r.ledger != nil {
		_ = r.ledger.Append("xdr.permit.revoked", id, "revoked")
	}
	return ok
}

func (r *v6Runtime) Reviews() []permits.ReviewItem {
	if r == nil || r.permitBroker == nil {
		return []permits.ReviewItem{}
	}
	out := r.permitBroker.Reviews()
	if out == nil {
		return []permits.ReviewItem{}
	}
	return out
}

func (r *v6Runtime) AckReview(id string) bool {
	if r == nil || r.permitBroker == nil {
		return false
	}
	return r.permitBroker.AckReview(id)
}

func (r *v6Runtime) AckReviewsBatch(ids []string, ackAll bool) int {
	if r == nil || r.permitBroker == nil {
		return 0
	}
	return r.permitBroker.AckReviewsBatch(ids, ackAll)
}

func (r *v6Runtime) DismissReview(id string) bool {
	if r == nil || r.permitBroker == nil {
		return false
	}
	return r.permitBroker.DismissReview(id)
}

func (r *v6Runtime) ChameleonStatus() chameleon.StatusProjection {
	if r == nil {
		return chameleon.StatusProjection{Schema: chameleon.SchemaV1}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.chameleonStatus
}

func (r *v6Runtime) SecCritStatus() SecCritReport {
	if r == nil || r.secCrit == nil {
		return newSecCritTracker().status("")
	}
	return r.secCrit.status(r.dataRoot)
}

func (r *v6Runtime) SecCritStatusAny() any {
	return r.SecCritStatus()
}
