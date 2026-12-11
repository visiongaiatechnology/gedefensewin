// STATUS: DIAMANT VGT SUPREME
package chameleon

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	SchemaV1         = "vgt-gedefense-chameleon-v1"
	ManifestMaxBytes = 16 * 1024
)

// Manifest models the opt-in install-time identity profile aligned with
// Linux 6.3.0 vgt-gedefense-chameleon-v1 for Windows high-risk targets.
type Manifest struct {
	Schema            string `json:"schema"`
	InstallID         string `json:"install_id"`
	ServiceName       string `json:"service_name"`
	InstallDir        string `json:"install_dir"`
	StateDir          string `json:"state_dir"`
	PublicPort        int    `json:"public_port"`
	NeutralUnitPrefix string `json:"neutral_unit_prefix"`
}

// StatusProjection keeps raw manifest paths/tokens off unprivileged responses.
type StatusProjection struct {
	Active         bool   `json:"active"`
	Schema         string `json:"schema"`
	InstallID      string `json:"install_id,omitempty"`
	ProfileHash    string `json:"profile_hash,omitempty"`
	PortConfigured int    `json:"port_configured,omitempty"`
}

// LoadManifest reads and strictly validates a Chameleon manifest file.
// Absent manifests return Active=false without error; corrupt/invalid
// manifests fail closed instead of silently downgrading.
func LoadManifest(path string) (StatusProjection, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return StatusProjection{Active: false, Schema: SchemaV1}, nil
		}
		return StatusProjection{}, fmt.Errorf("chameleon manifest unavailable: %w", err)
	}
	if len(raw) == 0 || len(raw) > ManifestMaxBytes {
		return StatusProjection{}, errors.New("chameleon manifest exceeds size bounds")
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return StatusProjection{}, fmt.Errorf("invalid chameleon manifest: %w", err)
	}
	if m.Schema != SchemaV1 {
		return StatusProjection{}, errors.New("unexpected chameleon manifest schema")
	}
	if !validNeutralID(m.InstallID) || !validNeutralID(m.ServiceName) || !validNeutralID(m.NeutralUnitPrefix) {
		return StatusProjection{}, errors.New("chameleon neutral identifiers rejected")
	}
	if !filepath.IsAbs(m.InstallDir) || !filepath.IsAbs(m.StateDir) {
		return StatusProjection{}, errors.New("chameleon install/state directories must be absolute")
	}
	if m.PublicPort < 1024 || m.PublicPort > 65535 {
		return StatusProjection{}, errors.New("chameleon public_port outside 1024..65535")
	}
	sum := sha256.Sum256(raw)
	return StatusProjection{
		Active:         true,
		Schema:         SchemaV1,
		InstallID:      m.InstallID,
		ProfileHash:    hex.EncodeToString(sum[:]),
		PortConfigured: m.PublicPort,
	}, nil
}

func validNeutralID(s string) bool {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 3 || len(trimmed) > 64 {
		return false
	}
	for _, r := range trimmed {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
