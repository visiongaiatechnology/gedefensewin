// STATUS: DIAMANT VGT SUPREME
package server

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/agentlease"
)

var agentLeaseIDRE = regexp.MustCompile(`^[0-9a-f]{16}$`)

func (s *Server) ensureAgentLease() (*agentlease.Manager, error) {
	s.agentLeaseMu.Lock()
	defer s.agentLeaseMu.Unlock()
	if s.agentLease != nil {
		return s.agentLease, nil
	}
	dir := strings.TrimSpace(s.agentLeaseDir)
	if dir == "" {
		base := strings.TrimSpace(os.Getenv("ProgramData"))
		if base == "" {
			return nil, errors.New("ProgramData is unavailable for agent lease store")
		}
		dir = filepath.Join(base, "VisionGaiaTechnology", "GeDefense", "agent-lease")
	}
	mgr, err := agentlease.NewManager(dir, s.clock)
	if err != nil {
		return nil, err
	}
	s.agentLease = mgr
	return mgr, nil
}

func (s *Server) authenticateAgentLease(rawToken string) (authContext, bool) {
	mgr, err := s.ensureAgentLease()
	if err != nil {
		return authContext{}, false
	}
	lease, err := mgr.Verify(rawToken)
	if err != nil {
		return authContext{}, false
	}
	scopes, ok := normaliseScopeList(lease.Scopes)
	if !ok || scopes.has(scopeWindow) {
		return authContext{}, false
	}
	exp, err := time.Parse(time.RFC3339, lease.ExpiresAt)
	if err != nil {
		return authContext{}, false
	}
	return authContext{
		agentLease:   true,
		agentLeaseID: lease.ID,
		client:       "agent:" + lease.Client,
		scopes:       scopes,
		expires:      exp,
	}, true
}

func (s *Server) agentLeaseStatus(w http.ResponseWriter, _ *http.Request) {
	setGuardianSensitiveHeaders(w)
	mgr, err := s.ensureAgentLease()
	if err != nil {
		s.writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "agent lease store unavailable"})
		return
	}
	s.writeJSON(w, http.StatusOK, mgr.Status())
}

func (s *Server) agentLeaseGrant(w http.ResponseWriter, r *http.Request) {
	setGuardianSensitiveHeaders(w)
	if s.guardianRejectCrossSite(w, r) {
		return
	}
	if auth, ok := authContextFrom(r); !ok || auth.agentLease {
		s.writeError(w, http.StatusForbidden, "agent lease cannot mint leases")
		return
	}
	var body struct {
		Client   string   `json:"client"`
		Label    string   `json:"label"`
		Scopes   []string `json:"scopes"`
		TTLHours int      `json:"ttl_hours"`
		Reason   string   `json:"reason"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid agent lease request"})
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unexpected trailing data"})
		return
	}
	ttl := agentlease.DefaultTTL
	if body.TTLHours > 0 {
		ttl = time.Duration(body.TTLHours) * time.Hour
	} else if body.TTLHours < 0 {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": agentlease.ErrInvalidTTL.Error()})
		return
	}
	mgr, err := s.ensureAgentLease()
	if err != nil {
		s.writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "agent lease store unavailable"})
		return
	}
	result, err := mgr.Grant(agentlease.GrantRequest{
		Client: body.Client,
		Label:  body.Label,
		Scopes: body.Scopes,
		TTL:    ttl,
		Reason: body.Reason,
	})
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, agentlease.ErrMaxLeasesReached) {
			status = http.StatusConflict
		}
		s.writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	if s.ledger != nil {
		detail := "client=" + result.Lease.Client + "; scopes=" + strings.Join(result.Lease.Scopes, ",") + "; expires=" + result.Lease.ExpiresAt
		if err := s.ledger.Append("agent_lease.granted", result.Lease.ID, detail); err != nil {
			log.Printf("agent lease grant evidence: %v", err)
		}
	}
	s.writeJSON(w, http.StatusCreated, result)
}

func (s *Server) agentLeaseRevoke(w http.ResponseWriter, r *http.Request) {
	setGuardianSensitiveHeaders(w)
	if s.guardianRejectCrossSite(w, r) {
		return
	}
	if auth, ok := authContextFrom(r); !ok || auth.agentLease {
		s.writeError(w, http.StatusForbidden, "agent lease cannot revoke leases")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !agentLeaseIDRE.MatchString(id) {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid lease id"})
		return
	}
	mgr, err := s.ensureAgentLease()
	if err != nil {
		s.writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "agent lease store unavailable"})
		return
	}
	if err := mgr.Revoke(id); err != nil {
		s.writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	if s.ledger != nil {
		if err := s.ledger.Append("agent_lease.revoked", id, "operator_revoke"); err != nil {
			log.Printf("agent lease revoke evidence: %v", err)
		}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": id})
}

func (s *Server) agentLeaseRevokeAll(w http.ResponseWriter, r *http.Request) {
	setGuardianSensitiveHeaders(w)
	if s.guardianRejectCrossSite(w, r) {
		return
	}
	if auth, ok := authContextFrom(r); !ok || auth.agentLease {
		s.writeError(w, http.StatusForbidden, "agent lease cannot revoke leases")
		return
	}
	mgr, err := s.ensureAgentLease()
	if err != nil {
		s.writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "agent lease store unavailable"})
		return
	}
	count, err := mgr.RevokeAll()
	if err != nil {
		s.writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "agent lease revoke failed"})
		return
	}
	if s.ledger != nil {
		if err := s.ledger.Append("agent_lease.revoked_all", "all", "operator_revoke"); err != nil {
			log.Printf("agent lease revoke-all evidence: %v", err)
		}
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked_count": count})
}
