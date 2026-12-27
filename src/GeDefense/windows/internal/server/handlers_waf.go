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
	"strings"

	platformatomic "github.com/visiongaiatechnology/gedefense/windows/internal/platform/atomic"
	"github.com/visiongaiatechnology/gedefense/windows/internal/waf"
)

const maxWAFConfigBytes = 8 << 10

func (s *Server) resolvedWAFConfigPath() (string, error) {
	if custom := strings.TrimSpace(s.wafConfigPath); custom != "" {
		return custom, nil
	}
	base := strings.TrimSpace(os.Getenv("ProgramData"))
	if base == "" || !filepath.IsAbs(base) {
		return "", errors.New("ProgramData is unavailable for WAF config")
	}
	return filepath.Join(base, "VGT", "GeDefense", "waf", "config.json"), nil
}

func (s *Server) loadSavedWAFConfig() waf.Config {
	cfg := waf.DefaultConfig()
	path, err := s.resolvedWAFConfigPath()
	if err != nil {
		return cfg
	}
	info, err := os.Lstat(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("waf config stat failed (defaulting to disabled): %v", err)
		}
		return cfg
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > maxWAFConfigBytes {
		log.Printf("waf config boundary rejected (defaulting to disabled): %s", path)
		return cfg
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		log.Printf("waf config read failed (defaulting to disabled): %v", err)
		return cfg
	}
	rawText := strings.TrimPrefix(string(raw), "\ufeff")
	var loaded waf.Config
	dec := json.NewDecoder(strings.NewReader(rawText))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&loaded); err != nil {
		log.Printf("waf config decode failed (defaulting to disabled): %v", err)
		return cfg
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		log.Printf("waf config trailing data rejected (defaulting to disabled)")
		return cfg
	}
	valid, err := loaded.Validate()
	if err != nil {
		log.Printf("waf config validation failed (defaulting to disabled): %v", err)
		return cfg
	}
	return valid
}

func (s *Server) saveWAFConfig(cfg waf.Config) error {
	path, err := s.resolvedWAFConfigPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return platformatomic.WriteFile(path, ".waf-cfg-*.tmp", append(data, '\n'))
}

func (s *Server) ensureWAF() (*waf.Engine, error) {
	s.wafMu.Lock()
	defer s.wafMu.Unlock()
	if s.waf != nil {
		return s.waf, nil
	}
	eng, err := waf.New(s.loadSavedWAFConfig(), s.ledger)
	if err != nil {
		return nil, err
	}
	s.waf = eng
	return eng, nil
}

// StartWAF restores and binds the persisted L7 WAF listener when enabled=true.
func (s *Server) StartWAF() error {
	eng, err := s.ensureWAF()
	if err != nil {
		return err
	}
	if !eng.Status().Enabled {
		return nil
	}
	return eng.Start()
}

// StopWAF gracefully shuts down an active L7 WAF listener on service stop.
func (s *Server) StopWAF() error {
	s.wafMu.Lock()
	eng := s.waf
	s.wafMu.Unlock()
	if eng == nil {
		return nil
	}
	return eng.Stop()
}

func (s *Server) wafStatus(w http.ResponseWriter, _ *http.Request) {
	eng, err := s.ensureWAF()
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "waf unavailable")
		return
	}
	s.writeJSON(w, http.StatusOK, eng.Status())
}

func (s *Server) wafEvents(w http.ResponseWriter, r *http.Request) {
	limit, err := parseBoundedInteger(r.URL.Query().Get("limit"), 100, 1, waf.MaxEventsRetained)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid limit")
		return
	}
	eng, err := s.ensureWAF()
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "waf unavailable")
		return
	}
	s.writeJSON(w, http.StatusOK, eng.Events(limit))
}

func (s *Server) wafUpdateConfig(w http.ResponseWriter, r *http.Request) {
	if s.guardianRejectCrossSite(w, r) {
		return
	}
	if s.rejectAgentLease(w, r) {
		return
	}
	var cfg waf.Config
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxWAFConfigBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid waf configuration")
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		s.writeError(w, http.StatusBadRequest, "unexpected trailing data")
		return
	}
	valid, err := cfg.Validate()
	if err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	eng, err := s.ensureWAF()
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "waf unavailable")
		return
	}
	status, err := eng.UpdateConfig(valid)
	if err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err := s.saveWAFConfig(valid); err != nil {
		log.Printf("waf config persist failed: %v", err)
		s.writeError(w, http.StatusInternalServerError, "waf configuration active but could not be persisted")
		return
	}
	s.writeJSON(w, http.StatusOK, status)
}

func (s *Server) wafInspect(w http.ResponseWriter, r *http.Request) {
	var in waf.InspectInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid inspect payload")
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		s.writeError(w, http.StatusBadRequest, "unexpected trailing data")
		return
	}
	eng, err := s.ensureWAF()
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "waf unavailable")
		return
	}
	decision, err := eng.InspectInput(in)
	if err != nil {
		s.writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.writeJSON(w, http.StatusOK, decision)
}
