// STATUS: DIAMANT VGT SUPREME
package server

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/guardian"
)

var guardianClientIDRE = regexp.MustCompile(`^[0-9a-f]{16}$`)

func (s *Server) ensureGuardian() (*guardian.Manager, error) {
	s.guardianMu.Lock()
	defer s.guardianMu.Unlock()
	if s.guardian != nil {
		return s.guardian, nil
	}
	dir := strings.TrimSpace(s.guardianDir)
	if dir == "" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = os.TempDir()
		}
		dir = filepath.Join(base, "VisionGaiaTechnology", "GeDefense", "guardian")
	}
	nodeID, _ := os.Hostname()
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		nodeID = "gedefense-win-node"
	}
	mgr, err := guardian.NewManager(dir, nodeID, s.version, s.guardianSnapshotMessage, nil)
	if err != nil {
		return nil, err
	}
	s.guardian = mgr
	return mgr, nil
}

func (s *Server) guardianSnapshotMessage() guardian.Message {
	level := "nominal"
	phase := "active"
	protLevel := "standard"
	summary := "GeDefense Windows V7 nominal"
	if s.mhx != nil {
		st := s.mhx.Status()
		if st.ProtectionMode != "" {
			protLevel = st.ProtectionMode
		}
		if st.Telemetry != "" {
			phase = strings.ToLower(st.Telemetry)
		}
		if st.ProtectionHealth != "" && !strings.EqualFold(st.ProtectionHealth, "HEALTHY") && !strings.EqualFold(st.ProtectionHealth, "ACTIVE") {
			level = "elevated"
			summary = "MHX health: " + st.ProtectionHealth
		}
		return guardian.Message{
			Product:         guardian.ProductWindows,
			Level:           level,
			Phase:           phase,
			ProtectionLevel: protLevel,
			Blocked24h:      int(st.EventsBlocked),
			Summary:         summary,
		}
	}
	return guardian.Message{
		Product:         guardian.ProductWindows,
		Level:           level,
		Phase:           phase,
		ProtectionLevel: protLevel,
		Summary:         summary,
	}
}

func setGuardianSensitiveHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
	h.Set("Pragma", "no-cache")
	h.Set("Expires", "0")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

func (s *Server) guardianRejectCrossSite(w http.ResponseWriter, r *http.Request) bool {
	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if sfs != "" && sfs != "same-origin" && sfs != "none" {
		s.writeJSON(w, http.StatusForbidden, map[string]any{"error": "cross-site request rejected"})
		return true
	}
	return false
}

func (s *Server) guardianStatus(w http.ResponseWriter, _ *http.Request) {
	setGuardianSensitiveHeaders(w)
	mgr, err := s.ensureGuardian()
	if err != nil {
		s.writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "guardian unavailable"})
		return
	}
	s.writeJSON(w, http.StatusOK, mgr.Status())
}

func (s *Server) rejectAgentLease(w http.ResponseWriter, r *http.Request) bool {
	if auth, ok := authContextFrom(r); !ok || auth.agentLease {
		s.writeError(w, http.StatusForbidden, "agent lease cannot modify guardian pairing or configuration")
		return true
	}
	return false
}

func (s *Server) guardianUpdateConfig(w http.ResponseWriter, r *http.Request) {
	setGuardianSensitiveHeaders(w)
	if s.guardianRejectCrossSite(w, r) || s.rejectAgentLease(w, r) {
		return
	}
	var body struct {
		Enabled            bool   `json:"enabled"`
		ListenAddr         string `json:"listen_addr"`
		AdvertisedEndpoint string `json:"advertised_endpoint"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid guardian configuration body"})
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unexpected trailing data"})
		return
	}
	mgr, err := s.ensureGuardian()
	if err != nil {
		s.writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "guardian unavailable"})
		return
	}
	status, err := mgr.UpdateConfig(guardian.Config{
		Enabled:            body.Enabled,
		ListenAddr:         body.ListenAddr,
		AdvertisedEndpoint: body.AdvertisedEndpoint,
	})
	if err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.writeJSON(w, http.StatusOK, status)
}

func (s *Server) guardianPairStart(w http.ResponseWriter, r *http.Request) {
	setGuardianSensitiveHeaders(w)
	if s.guardianRejectCrossSite(w, r) || s.rejectAgentLease(w, r) {
		return
	}
	mgr, err := s.ensureGuardian()
	if err != nil {
		s.writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "guardian unavailable"})
		return
	}
	offer, err := mgr.StartPairing()
	if err != nil {
		s.writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	offer.Document.Product = guardian.ProductWindows
	s.writeJSON(w, http.StatusOK, offer)
}

func (s *Server) guardianPairDownload(w http.ResponseWriter, r *http.Request) {
	setGuardianSensitiveHeaders(w)
	if s.guardianRejectCrossSite(w, r) || s.rejectAgentLease(w, r) {
		return
	}
	mgr, err := s.ensureGuardian()
	if err != nil {
		s.writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "guardian unavailable"})
		return
	}
	mint := r.URL.Query().Get("mint") == "1"
	filename, body, err := mgr.ActivePairDocumentBytes(mint)
	if err != nil {
		s.writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) guardianPairCancel(w http.ResponseWriter, r *http.Request) {
	setGuardianSensitiveHeaders(w)
	if s.guardianRejectCrossSite(w, r) || s.rejectAgentLease(w, r) {
		return
	}
	mgr, err := s.ensureGuardian()
	if err != nil {
		s.writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "guardian unavailable"})
		return
	}
	mgr.CancelPairing()
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cancelled_at": time.Now().UTC().Format(time.RFC3339)})
}

func (s *Server) guardianRevokeClient(w http.ResponseWriter, r *http.Request) {
	setGuardianSensitiveHeaders(w)
	if s.guardianRejectCrossSite(w, r) || s.rejectAgentLease(w, r) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !guardianClientIDRE.MatchString(id) {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid client id"})
		return
	}
	mgr, err := s.ensureGuardian()
	if err != nil {
		s.writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "guardian unavailable"})
		return
	}
	if err := mgr.RevokeClient(id); err != nil {
		s.writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": id})
}
