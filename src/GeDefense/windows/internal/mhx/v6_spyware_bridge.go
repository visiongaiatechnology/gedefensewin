// STATUS: DIAMANT VGT SUPREME
//go:build windows

package mhx

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

type signedTrustCacheEntry struct {
	trusted   bool
	checkedAt time.Time
}

var (
	styxSignCacheMu sync.Mutex
	styxSignCache   = make(map[string]signedTrustCacheEntry, 64)
)

// isStyxSignedTrustedBinary checks (with bounded 5-minute caching) whether an
// existing executable carries a valid Windows Authenticode or .cat catalog
// signature. Validly signed browsers, IDEs, and OS components must not trigger
// collateral global WFP IP blocks on HTTP/2 keepalives or DoH connections.
func isStyxSignedTrustedBinary(imagePath string) bool {
	trimmed := strings.TrimSpace(imagePath)
	if trimmed == "" || !filepath.IsAbs(trimmed) {
		return false
	}
	clean := filepath.Clean(trimmed)
	key := strings.ToLower(clean)
	now := time.Now().UTC()

	styxSignCacheMu.Lock()
	if cached, ok := styxSignCache[key]; ok && now.Sub(cached.checkedAt) < 5*time.Minute {
		styxSignCacheMu.Unlock()
		return cached.trusted
	}
	styxSignCacheMu.Unlock()

	info, err := os.Stat(clean)
	if err != nil || info.IsDir() {
		return false
	}
	res, sigErr := winapi.VerifyCodeSignature(clean)
	trusted := sigErr == nil && res.Trusted && (res.Status == winapi.CodeSigEmbedded || res.Status == winapi.CodeSigCatalog)

	styxSignCacheMu.Lock()
	if len(styxSignCache) >= 512 {
		styxSignCache = make(map[string]signedTrustCacheEntry, 64)
	}
	styxSignCache[key] = signedTrustCacheEntry{trusted: trusted, checkedAt: now}
	styxSignCacheMu.Unlock()
	return trusted
}

// IsPathAllowlisted reports whether executablePath is explicitly trusted by
// Sentinel SystemApps / pinned Whitelist entries or belongs to GeDefense itself.
func (e *Engine) IsPathAllowlisted(executablePath string) bool {
	if e == nil {
		return false
	}
	clean := strings.TrimSpace(executablePath)
	if clean == "" {
		return false
	}
	if isGeDefenseBinary(clean) {
		return true
	}
	if e.sentinelStore == nil {
		return false
	}
	allowed, _, _ := e.sentinelStore.IsAppAllowed(clean)
	return allowed
}

// ContainSpywareImage locates live processes executing imagePath and freezes
// them reversibly with NtSuspendProcess via FreezeProcessTree. Protected OS
// processes and GeDefense binaries are never contained. Returns acted=true
// only when at least one verified process tree was frozen.
func (e *Engine) ContainSpywareImage(imagePath, reason string) (string, bool) {
	if e == nil {
		return "ACTIVE_ALERT_ONLY", false
	}
	clean := filepath.Clean(strings.TrimSpace(imagePath))
	if clean == "" || clean == "." {
		return "ACTIVE_ALERT_ONLY", false
	}
	if IsProtectedOSProcess("", clean) || isGeDefenseBinary(clean) {
		return "ACTIVE_ALERT_ONLY|PROTECTED_BOUNDARY", false
	}
	if e.IsPathAllowlisted(clean) {
		return "ACTIVE_ALERT_ONLY|ALLOWLISTED", false
	}

	entries, err := winapi.ProcessList()
	if err != nil || len(entries) == 0 {
		return "ACTIVE_ALERT_ONLY", false
	}
	targetBase := strings.ToLower(filepath.Base(clean))
	frozenCount := 0
	for _, entry := range entries {
		if entry.PID <= 4 || !strings.EqualFold(filepath.Base(entry.Image), targetBase) {
			continue
		}
		identity, idErr := winapi.OpenProcessIdentityAccess(entry.PID, winapi.ProcessQueryLimitedInformation)
		if idErr != nil {
			continue
		}
		livePath := identity.ImagePath
		creationNano := identity.CreationUnixNano
		_ = identity.Close()

		if !winapi.SameImagePath(livePath, clean) {
			continue
		}
		if IsProtectedOSProcess("", livePath) || isGeDefenseBinary(livePath) {
			continue
		}
		rec, freezeErr := e.FreezeProcessTree(TerminationTarget{
			PID:              entry.PID,
			CreationUnixNano: creationNano,
			ImagePath:        livePath,
			Reason:           reason,
		}, "v6.spyware.active")
		if freezeErr == nil && len(rec.Processes) > 0 {
			frozenCount += len(rec.Processes)
		}
	}
	if frozenCount > 0 {
		return fmt.Sprintf("ACTIVE_CONTAINED|FROZEN=%d", frozenCount), true
	}
	return "ACTIVE_ALERT_ONLY", false
}

// RecordStyxDNSAttribution feeds a verified live DNS lookup (from ETW
// Microsoft-Windows-DNS-Client) into StyxCollector, runs the observe-only
// 5-signal DNS tunnel detector, and unlocks STYX.EGRESS.DIRECT_IP cleanly.
func (e *Engine) RecordStyxDNSAttribution(pid uint32, queryName string) {
	if e == nil || pid == 0 {
		return
	}
	e.mu.RLock()
	styx := e.styx
	collector := e.styxCollector
	tunnel := e.dnsTunnel
	e.mu.RUnlock()
	if collector != nil {
		collector.RecordDNSAttribution(pid)
	}
	if styx != nil {
		styx.SetDNSObservationAvailable(true)
	}
	if tunnel != nil && strings.TrimSpace(queryName) != "" {
		if inc, fired := tunnel.Observe(pid, queryName, false); fired && e.ledger != nil {
			_ = e.ledger.Append("xdr.dns_tunnel", inc.Domain, strings.Join(inc.Signals, ","))
		}
	}
}

// DNSTunnelIncidents returns recent observe-only multi-signal DNS tunnel detections.
func (e *Engine) DNSTunnelIncidents() []DNSTunnelIncident {
	if e == nil || e.dnsTunnel == nil {
		return nil
	}
	return e.dnsTunnel.Alerts()
}
