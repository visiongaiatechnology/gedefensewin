// STATUS: DIAMANT VGT SUPREME
package server

import (
	"net/http"
	"strings"

	"github.com/visiongaiatechnology/gedefense/windows/internal/chameleon"
	"github.com/visiongaiatechnology/gedefense/windows/internal/gief"
	"github.com/visiongaiatechnology/gedefense/windows/internal/mhx"
	"github.com/visiongaiatechnology/gedefense/windows/internal/permits"
	"github.com/visiongaiatechnology/gedefense/windows/internal/sbc"
	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

type v6ParityProvider interface {
	GIEFCapability(wfpActive bool) gief.Capability
	SBCReport() sbc.Report
	Permits() []permits.PermitV1
	IssuePermit(permits.PermitV1) (permits.PermitV1, error)
	RevokePermit(string) bool
	Reviews() []permits.ReviewItem
	AckReview(string) bool
	DismissReview(string) bool
	ChameleonStatus() chameleon.StatusProjection
	ExtendedPosture() winapi.ExtendedPosture
	RawInputListeners() []winapi.RawInputListener
}

func (s *Server) parityProvider() (v6ParityProvider, bool) {
	if s.v6 == nil {
		return nil, false
	}
	p, ok := s.v6.(v6ParityProvider)
	return p, ok
}

func (s *Server) xdrSBCReport(w http.ResponseWriter, _ *http.Request) {
	p, ok := s.parityProvider()
	if !ok {
		s.writeJSON(w, http.StatusOK, sbc.NewFusionEngine(sbc.DefaultHalfLifeMin).SnapshotReport())
		return
	}
	s.writeJSON(w, http.StatusOK, p.SBCReport())
}

func (s *Server) xdrPermitsList(w http.ResponseWriter, _ *http.Request) {
	p, ok := s.parityProvider()
	if !ok {
		s.writeJSON(w, http.StatusOK, map[string]any{"permits": []permits.PermitV1{}})
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"permits": p.Permits()})
}

func (s *Server) xdrPermitIssue(w http.ResponseWriter, r *http.Request) {
	p, ok := s.parityProvider()
	if !ok {
		s.writeError(w, http.StatusServiceUnavailable, "permit broker unavailable")
		return
	}
	var req permits.PermitV1
	if err := decodeJSONBounded(w, r, &req, 32<<10); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid permit request")
		return
	}
	issued, err := p.IssuePermit(req)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.writeJSON(w, http.StatusCreated, issued)
}

func (s *Server) xdrPermitDelete(w http.ResponseWriter, r *http.Request) {
	p, ok := s.parityProvider()
	if !ok {
		s.writeError(w, http.StatusServiceUnavailable, "permit broker unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || !p.RevokePermit(id) {
		s.writeError(w, http.StatusNotFound, "permit not found")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"revoked": id})
}

func (s *Server) xdrReviewList(w http.ResponseWriter, _ *http.Request) {
	p, ok := s.parityProvider()
	if !ok {
		s.writeJSON(w, http.StatusOK, map[string]any{"reviews": []permits.ReviewItem{}})
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"reviews": p.Reviews()})
}

func (s *Server) xdrReviewAck(w http.ResponseWriter, r *http.Request) {
	p, ok := s.parityProvider()
	if !ok {
		s.writeError(w, http.StatusServiceUnavailable, "review queue unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || !p.AckReview(id) {
		s.writeError(w, http.StatusNotFound, "review item not found")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"acked": id})
}

func (s *Server) xdrReviewAckBatch(w http.ResponseWriter, r *http.Request) {
	p, ok := s.parityProvider()
	if !ok {
		s.writeError(w, http.StatusServiceUnavailable, "review queue unavailable")
		return
	}
	batch, ok := p.(interface{ AckReviewsBatch([]string, bool) int })
	if !ok {
		s.writeError(w, http.StatusServiceUnavailable, "batch review ack unavailable")
		return
	}
	var input struct {
		IDs    []string `json:"ids"`
		All    bool     `json:"all"`
		Reason string   `json:"reason"`
	}
	if err := decodeJSONBounded(w, r, &input, 64<<10); err != nil || validateReason(input.Reason) != nil {
		s.writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if len(input.IDs) > 256 || (!input.All && len(input.IDs) == 0) {
		s.writeError(w, http.StatusBadRequest, "provide 1..256 ids or all=true")
		return
	}
	acked := batch.AckReviewsBatch(input.IDs, input.All)
	if s.ledger != nil && acked > 0 {
		_ = s.ledger.Append("xdr.review.ack_batch", "bulk", strings.TrimSpace(input.Reason))
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"acked": acked})
}

func (s *Server) xdrReviewDismiss(w http.ResponseWriter, r *http.Request) {
	p, ok := s.parityProvider()
	if !ok {
		s.writeError(w, http.StatusServiceUnavailable, "review queue unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || !p.DismissReview(id) {
		s.writeError(w, http.StatusNotFound, "review item not found")
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"dismissed": id})
}

func (s *Server) chameleonStatusHandler(w http.ResponseWriter, _ *http.Request) {
	p, ok := s.parityProvider()
	if !ok {
		s.writeJSON(w, http.StatusOK, chameleon.StatusProjection{Active: false, Schema: chameleon.SchemaV1})
		return
	}
	s.writeJSON(w, http.StatusOK, p.ChameleonStatus())
}

func (s *Server) giefCapabilityHandler(w http.ResponseWriter, _ *http.Request) {
	wfpActive := false
	if s.mhx != nil {
		wfpActive = s.mhx.StyxStatus().WFPActive
	}
	p, ok := s.parityProvider()
	if !ok {
		s.writeJSON(w, http.StatusOK, gief.WindowsTrackACapability(false, wfpActive, false))
		return
	}
	s.writeJSON(w, http.StatusOK, p.GIEFCapability(wfpActive))
}

func (s *Server) v6ExtendedPostureHandler(w http.ResponseWriter, _ *http.Request) {
	p, ok := s.parityProvider()
	if !ok {
		posture, _ := winapi.ReadExtendedPosture()
		s.writeJSON(w, http.StatusOK, map[string]any{
			"posture":           posture,
			"rawInputListeners": []winapi.RawInputListener{},
		})
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"posture":           p.ExtendedPosture(),
		"rawInputListeners": p.RawInputListeners(),
	})
}

func (s *Server) xdrSecCritHandler(w http.ResponseWriter, _ *http.Request) {
	if s.v6 != nil {
		if provider, ok := s.v6.(interface{ SecCritStatusAny() any }); ok {
			s.writeJSON(w, http.StatusOK, provider.SecCritStatusAny())
			return
		}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"quota_healthy": true, "degraded": false})
}

func (s *Server) v6IsolationHandler(w http.ResponseWriter, _ *http.Request) {
	if s.v6 != nil {
		if provider, ok := s.v6.(interface{ IsolationStatusAny() any }); ok {
			s.writeJSON(w, http.StatusOK, provider.IsolationStatusAny())
			return
		}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"lockdown":    map[string]any{"state": "DISABLED"},
		"parserCells": map[string]any{"enabled": false},
	})
}

func (s *Server) xdrDNSTunnelHandler(w http.ResponseWriter, _ *http.Request) {
	incidents := []mhx.DNSTunnelIncident{}
	if provider, ok := s.mhx.(interface {
		DNSTunnelIncidents() []mhx.DNSTunnelIncident
	}); ok {
		if raw := provider.DNSTunnelIncidents(); len(raw) > 0 {
			incidents = raw
		}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"incidents": incidents})
}
