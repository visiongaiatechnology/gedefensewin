// STATUS: DIAMANT VGT SUPREME
package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	platformatomic "github.com/visiongaiatechnology/gedefense/windows/internal/platform/atomic"
)

const (
	operatorPasswordSchema      = 1
	operatorPasswordAlg         = "scrypt-rfc7914"
	operatorPasswordN           = 16384
	operatorPasswordR           = 8
	operatorPasswordP           = 1
	operatorPasswordSaltBytes   = 16
	operatorPasswordHashBytes   = 32
	operatorPasswordMinLen      = 10
	operatorPasswordMaxBytes    = 128
	operatorPasswordMaxFileSize = 4 << 10
	operatorPasswordMaxFailures = 5
	operatorPasswordLockoutDur  = 5 * time.Minute
	operatorPasswordClientName  = "password-ui"
)

type operatorPasswordRecord struct {
	SchemaVersion int    `json:"schemaVersion"`
	Algorithm     string `json:"algorithm"`
	N             int    `json:"n"`
	R             int    `json:"r"`
	P             int    `json:"p"`
	SaltHex       string `json:"saltHex"`
	HashHex       string `json:"hashHex"`
	RequireOnOpen bool   `json:"requireOnOpen"`
	UpdatedUTC    string `json:"updatedUtc"`
}

type passwordAuthState struct {
	failedAttempts int
	lockedUntil    time.Time
}

func (s *Server) resolvedOperatorPasswordPath() (string, error) {
	if custom := strings.TrimSpace(s.operatorPasswordPath); custom != "" {
		return custom, nil
	}
	base := strings.TrimSpace(os.Getenv("ProgramData"))
	if base == "" || !filepath.IsAbs(base) {
		return "", errors.New("ProgramData is unavailable for operator password store")
	}
	return filepath.Join(base, "VGT", "GeDefense", "auth", "operator-password.json"), nil
}

func (s *Server) loadOperatorPassword() (*operatorPasswordRecord, bool, error) {
	path, err := s.resolvedOperatorPasswordPath()
	if err != nil {
		return nil, false, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > operatorPasswordMaxFileSize {
		return nil, false, errors.New("operator password file boundary rejected")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	var rec operatorPasswordRecord
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return nil, false, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, false, errors.New("operator password file trailing data rejected")
	}
	if rec.SchemaVersion != operatorPasswordSchema || rec.Algorithm != operatorPasswordAlg {
		return nil, false, errors.New("operator password format unsupported")
	}
	if rec.N != operatorPasswordN || rec.R != operatorPasswordR || rec.P != operatorPasswordP {
		return nil, false, errors.New("operator password parameters rejected")
	}
	salt, err := hex.DecodeString(rec.SaltHex)
	if err != nil || len(salt) != operatorPasswordSaltBytes {
		return nil, false, errors.New("operator password salt invalid")
	}
	hash, err := hex.DecodeString(rec.HashHex)
	if err != nil || len(hash) != operatorPasswordHashBytes {
		return nil, false, errors.New("operator password hash invalid")
	}
	return &rec, true, nil
}

func (s *Server) saveOperatorPassword(rec *operatorPasswordRecord) error {
	path, err := s.resolvedOperatorPasswordPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return platformatomic.WriteFile(path, ".op-pw-*.tmp", append(data, '\n'))
}

func validateNewOperatorPassword(pw string) error {
	if len(pw) > operatorPasswordMaxBytes {
		return errors.New("Passwort ist zu lang (max. 128 Bytes).")
	}
	if strings.ContainsRune(pw, 0) || strings.TrimSpace(pw) == "" {
		return errors.New("Passwort enthält ungültige Zeichen.")
	}
	if utf8.RuneCountInString(pw) < operatorPasswordMinLen {
		return fmt.Errorf("Passwort muss mindestens %d Zeichen lang sein.", operatorPasswordMinLen)
	}
	return nil
}

func hashOperatorPassword(pw string, requireOnOpen bool, now time.Time) (*operatorPasswordRecord, error) {
	salt := make([]byte, operatorPasswordSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	derived, err := scryptKey([]byte(pw), salt, operatorPasswordN, operatorPasswordR, operatorPasswordP, operatorPasswordHashBytes)
	if err != nil {
		return nil, err
	}
	defer clear(derived)
	return &operatorPasswordRecord{
		SchemaVersion: operatorPasswordSchema,
		Algorithm:     operatorPasswordAlg,
		N:             operatorPasswordN,
		R:             operatorPasswordR,
		P:             operatorPasswordP,
		SaltHex:       hex.EncodeToString(salt),
		HashHex:       hex.EncodeToString(derived),
		RequireOnOpen: requireOnOpen,
		UpdatedUTC:    now.UTC().Format(time.RFC3339),
	}, nil
}

func verifyOperatorPassword(rec *operatorPasswordRecord, candidate string) bool {
	if rec == nil || len(candidate) == 0 || len(candidate) > operatorPasswordMaxBytes {
		return false
	}
	salt, err := hex.DecodeString(rec.SaltHex)
	if err != nil || len(salt) != operatorPasswordSaltBytes {
		return false
	}
	want, err := hex.DecodeString(rec.HashHex)
	if err != nil || len(want) != operatorPasswordHashBytes {
		return false
	}
	got, err := scryptKey([]byte(candidate), salt, rec.N, rec.R, rec.P, len(want))
	if err != nil {
		return false
	}
	defer clear(got)
	return subtle.ConstantTimeCompare(got, want) == 1
}

// passwordUnlockRequired reports whether peer-PID browser auto-login must yield
// to explicit operator password unlock. Background service, Tray icon, and
// OS-identity operatorBroker remain unaffected.
func (s *Server) passwordUnlockRequired() bool {
	rec, ok, err := s.loadOperatorPassword()
	if err != nil {
		// Fail closed if an existing password file is unreadable/corrupted.
		log.Printf("operator password state unreadable (requiring manual unlock): %v", err)
		return true
	}
	return ok && rec.RequireOnOpen
}

func (s *Server) passwordLockoutRemaining(now time.Time) int {
	s.pwMu.Lock()
	defer s.pwMu.Unlock()
	if s.pwState.lockedUntil.IsZero() || !now.Before(s.pwState.lockedUntil) {
		return 0
	}
	sec := int(s.pwState.lockedUntil.Sub(now).Seconds())
	if sec < 1 {
		sec = 1
	}
	return sec
}

func (s *Server) dropPasswordSessionsLocked(keepToken string) {
	seen := make(map[*sessionRecord]struct{})
	var drop []string
	for _, rec := range s.sessions {
		if _, ok := seen[rec]; ok {
			continue
		}
		seen[rec] = struct{}{}
		if rec.token == keepToken || rec.previousToken == keepToken {
			continue
		}
		if rec.client == operatorPasswordClientName || rec.client == "center" {
			drop = append(drop, rec.token)
		}
	}
	for _, tok := range drop {
		s.dropSessionLocked(tok)
	}
}

func (s *Server) passwordStatus(w http.ResponseWriter, r *http.Request) {
	remoteHost := remoteHostOf(r)
	if !s.allowRate("pw-status:"+remoteHost, rateBootstrap) {
		s.writeError(w, http.StatusTooManyRequests, "request rate limited")
		return
	}
	now := s.clock()
	rec, ok, err := s.loadOperatorPassword()
	if err != nil {
		s.writeJSON(w, http.StatusOK, map[string]any{
			"configured":       true,
			"requireOnOpen":    true,
			"corrupt":          true,
			"lockedOutSeconds": s.passwordLockoutRemaining(now),
			"minLength":        operatorPasswordMinLen,
		})
		return
	}
	resp := map[string]any{
		"configured":       ok,
		"requireOnOpen":    ok && rec.RequireOnOpen,
		"lockedOutSeconds": s.passwordLockoutRemaining(now),
		"minLength":        operatorPasswordMinLen,
	}
	if ok && rec.UpdatedUTC != "" {
		resp["updatedUtc"] = rec.UpdatedUTC
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) passwordLogin(w http.ResponseWriter, r *http.Request) {
	if !s.originAllowed(r, false) {
		s.writeError(w, http.StatusForbidden, "request rejected")
		return
	}
	remoteHost := remoteHostOf(r)
	if !s.allowRate("pw-login:"+remoteHost, rateBootstrap) {
		w.Header().Set("Retry-After", "5")
		s.writeError(w, http.StatusTooManyRequests, "request rate limited")
		return
	}
	var input struct {
		Password string `json:"password"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		s.writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	now := s.clock()
	if rem := s.passwordLockoutRemaining(now); rem > 0 {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", rem))
		s.writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":            fmt.Sprintf("Zu viele Fehlversuche. Gesperrt für %d Sekunden.", rem),
			"lockedOutSeconds": rem,
		})
		return
	}
	// Serialize scrypt checks so concurrent guesses stay bounded to ~16 MiB RAM.
	s.pwVerifyMu.Lock()
	defer s.pwVerifyMu.Unlock()
	now = s.clock()
	if rem := s.passwordLockoutRemaining(now); rem > 0 {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", rem))
		s.writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":            fmt.Sprintf("Zu viele Fehlversuche. Gesperrt für %d Sekunden.", rem),
			"lockedOutSeconds": rem,
		})
		return
	}
	rec, ok, err := s.loadOperatorPassword()
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "Passwort-Speicher nicht lesbar; bitte Notfall-Zugang (Operator-Key) nutzen.")
		return
	}
	if !ok {
		s.writeError(w, http.StatusConflict, "Kein Operator-Passwort eingerichtet.")
		return
	}
	if !verifyOperatorPassword(rec, input.Password) {
		s.pwMu.Lock()
		s.pwState.failedAttempts++
		lockedSec := 0
		if s.pwState.failedAttempts >= operatorPasswordMaxFailures {
			s.pwState.failedAttempts = 0
			s.pwState.lockedUntil = now.Add(operatorPasswordLockoutDur)
			lockedSec = int(operatorPasswordLockoutDur.Seconds())
		}
		s.pwMu.Unlock()
		if s.ledger != nil {
			if lockedSec > 0 {
				_ = s.ledger.Append("auth.password", "lockout", "5-failed-attempts")
			} else {
				_ = s.ledger.Append("auth.password", "login-failed", "invalid-password")
			}
		}
		if lockedSec > 0 {
			w.Header().Set("Retry-After", fmt.Sprintf("%d", lockedSec))
			s.writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":            fmt.Sprintf("Zu viele Fehlversuche. Gesperrt für %d Sekunden.", lockedSec),
				"lockedOutSeconds": lockedSec,
			})
			return
		}
		s.writeError(w, http.StatusUnauthorized, "Falsches Operator-Passwort.")
		return
	}
	s.pwMu.Lock()
	s.pwState.failedAttempts = 0
	s.pwState.lockedUntil = time.Time{}
	s.pwMu.Unlock()

	s.sessionMu.Lock()
	s.purgeSessionsLocked(now)
	token, sess, err := s.createSessionLocked(now, operatorPasswordClientName, scopeAll, sessionAbsoluteLifetime)
	s.sessionMu.Unlock()
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "session initialization failed")
		return
	}
	s.setSessionCookie(w, token, sess.expires)
	s.auditSession("created:operator-password", sess.client, sess.scopes, token)
	if s.ledger != nil {
		_ = s.ledger.Append("auth.password", "login-ok", operatorPasswordClientName)
	}
	s.writeJSON(w, http.StatusOK, map[string]bool{"authenticated": true})
}

func (s *Server) passwordConfig(w http.ResponseWriter, r *http.Request) {
	if s.guardianRejectCrossSite(w, r) {
		return
	}
	if s.rejectAgentLease(w, r) {
		return
	}
	auth, ok := authContextFrom(r)
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "authorization required")
		return
	}
	var input struct {
		Action          string `json:"action"` // "set" | "update" | "disable"
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
		RequireOnOpen   *bool  `json:"requireOnOpen"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		s.writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	action := strings.ToLower(strings.TrimSpace(input.Action))
	now := s.clock()
	s.pwVerifyMu.Lock()
	defer s.pwVerifyMu.Unlock()

	existing, exists, loadErr := s.loadOperatorPassword()
	if loadErr != nil && !auth.master {
		s.writeError(w, http.StatusInternalServerError, "Passwort-Speicher beschädigt; zum Zurücksetzen Notfall-Zugang (Operator-Key) nutzen.")
		return
	}
	if exists && !auth.master {
		if !verifyOperatorPassword(existing, input.CurrentPassword) {
			if s.ledger != nil {
				_ = s.ledger.Append("auth.password", "config-denied", "invalid-current-password")
			}
			s.writeError(w, http.StatusForbidden, "Aktuelles Passwort ist nicht korrekt.")
			return
		}
	}

	switch action {
	case "set":
		if err := validateNewOperatorPassword(input.NewPassword); err != nil {
			s.writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		requireOnOpen := true
		if input.RequireOnOpen != nil {
			requireOnOpen = *input.RequireOnOpen
		}
		rec, err := hashOperatorPassword(input.NewPassword, requireOnOpen, now)
		if err != nil {
			s.writeError(w, http.StatusInternalServerError, "Passwort konnte nicht gehasht werden.")
			return
		}
		if err := s.saveOperatorPassword(rec); err != nil {
			log.Printf("operator password save failed: %v", err)
			s.writeError(w, http.StatusInternalServerError, "Passwort konnte nicht gespeichert werden.")
			return
		}
		s.pwMu.Lock()
		s.pwState.failedAttempts = 0
		s.pwState.lockedUntil = time.Time{}
		s.pwMu.Unlock()

		// Revoke other browser sessions; keep the caller unlocked with a fresh session.
		s.sessionMu.Lock()
		s.dropPasswordSessionsLocked("")
		var newToken string
		var newSess *sessionRecord
		if !auth.master {
			newToken, newSess, err = s.createSessionLocked(now, operatorPasswordClientName, scopeAll, sessionAbsoluteLifetime)
		}
		s.sessionMu.Unlock()
		if err == nil && newSess != nil {
			s.setSessionCookie(w, newToken, newSess.expires)
		}
		if s.ledger != nil {
			_ = s.ledger.Append("auth.password", "configured", fmt.Sprintf("require_on_open=%t", requireOnOpen))
		}
		s.writeJSON(w, http.StatusOK, map[string]any{
			"configured":    true,
			"requireOnOpen": rec.RequireOnOpen,
			"updatedUtc":    rec.UpdatedUTC,
			"minLength":     operatorPasswordMinLen,
		})
	case "update":
		if !exists || existing == nil {
			s.writeError(w, http.StatusConflict, "Kein Operator-Passwort eingerichtet.")
			return
		}
		if input.RequireOnOpen == nil {
			s.writeError(w, http.StatusBadRequest, "requireOnOpen fehlt.")
			return
		}
		updated := *existing
		updated.RequireOnOpen = *input.RequireOnOpen
		updated.UpdatedUTC = now.UTC().Format(time.RFC3339)
		if err := s.saveOperatorPassword(&updated); err != nil {
			s.writeError(w, http.StatusInternalServerError, "Einstellung konnte nicht gespeichert werden.")
			return
		}
		if s.ledger != nil {
			_ = s.ledger.Append("auth.password", "updated", fmt.Sprintf("require_on_open=%t", updated.RequireOnOpen))
		}
		s.writeJSON(w, http.StatusOK, map[string]any{
			"configured":    true,
			"requireOnOpen": updated.RequireOnOpen,
			"updatedUtc":    updated.UpdatedUTC,
			"minLength":     operatorPasswordMinLen,
		})
	case "disable":
		if !exists {
			s.writeJSON(w, http.StatusOK, map[string]any{"configured": false, "requireOnOpen": false, "minLength": operatorPasswordMinLen})
			return
		}
		path, err := s.resolvedOperatorPasswordPath()
		if err != nil {
			s.writeError(w, http.StatusInternalServerError, "Passwort-Speicher nicht verfügbar.")
			return
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.writeError(w, http.StatusInternalServerError, "Passwort konnte nicht entfernt werden.")
			return
		}
		s.pwMu.Lock()
		s.pwState.failedAttempts = 0
		s.pwState.lockedUntil = time.Time{}
		s.pwMu.Unlock()
		if s.ledger != nil {
			_ = s.ledger.Append("auth.password", "disabled", "operator-removed")
		}
		s.writeJSON(w, http.StatusOK, map[string]any{"configured": false, "requireOnOpen": false, "minLength": operatorPasswordMinLen})
	default:
		s.writeError(w, http.StatusBadRequest, "invalid action")
	}
}
