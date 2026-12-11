// STATUS: DIAMANT VGT SUPREME
package app

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// S12 High-Priority Security Ring & Vault Quota parity with Linux 6.3.0
// (control/xdr_sec_crit.go): separates critical evidence from bulk telemetry
// so bulk floods cannot displace high-priority spyware/credential events.
const (
	SecCritVaultQuotaBytes int64 = 1 << 30 // 1 GiB combined Vault/Operations quota
	SecCritCriticalRingCap int   = 512
	secCritFloodMinGap           = 5 * time.Minute
	secCritFloodRuleID           = "XDR.TELEMETRY_FLOOD_SUPPRESSION"
)

// SecCritReport projects bounded S12 priority-ring and Vault quota health.
type SecCritReport struct {
	CriticalRingDepth   int       `json:"critical_ring_depth"`
	CriticalRingCap     int       `json:"critical_ring_cap"`
	CriticalEventsTotal uint64    `json:"critical_events_total"`
	CriticalDrops       uint64    `json:"critical_drops"`
	BulkSuppressed      uint64    `json:"bulk_suppressed"`
	Degraded            bool      `json:"degraded"`
	FloodSuppression    bool      `json:"flood_suppression"`
	VaultUsedBytes      int64     `json:"vault_used_bytes"`
	VaultQuotaBytes     int64     `json:"vault_quota_bytes"`
	QuotaHealthy        bool      `json:"quota_healthy"`
	UpdatedUTC          time.Time `json:"updated_utc"`
}

type secCritTracker struct {
	mu             sync.Mutex
	ring           []string
	criticalTotal  uint64
	criticalDrops  uint64
	bulkSuppressed uint64
	lastFloodAlert time.Time
	now            func() time.Time
}

func newSecCritTracker() *secCritTracker {
	return &secCritTracker{
		ring: make([]string, 0, 64),
		now:  time.Now,
	}
}

func (s *secCritTracker) recordCritical(id string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.criticalTotal++
	if len(s.ring) >= SecCritCriticalRingCap {
		s.criticalDrops++
		copy(s.ring, s.ring[1:])
		s.ring[len(s.ring)-1] = id
		return
	}
	s.ring = append(s.ring, id)
}

func (s *secCritTracker) recordBulkSuppressed(count uint64) (emitFloodNotice bool) {
	if s == nil || count == 0 {
		return false
	}
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bulkSuppressed += count
	if s.lastFloodAlert.IsZero() || now.Sub(s.lastFloodAlert) >= secCritFloodMinGap {
		s.lastFloodAlert = now
		return true
	}
	return false
}

func (s *secCritTracker) status(dataRoot string) SecCritReport {
	var used int64
	if dataRoot != "" {
		used = measureDirBytesBounded(dataRoot, 2048)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Linux 6.3.0 S12 rule: bulk throttling triggers flood_suppression notice
	// without falsely marking Degraded unless critical evidence was dropped!
	return SecCritReport{
		CriticalRingDepth:   len(s.ring),
		CriticalRingCap:     SecCritCriticalRingCap,
		CriticalEventsTotal: s.criticalTotal,
		CriticalDrops:       s.criticalDrops,
		BulkSuppressed:      s.bulkSuppressed,
		Degraded:            s.criticalDrops > 0,
		FloodSuppression:    s.bulkSuppressed > 0 || s.criticalDrops > 0,
		VaultUsedBytes:      used,
		VaultQuotaBytes:     SecCritVaultQuotaBytes,
		QuotaHealthy:        used <= SecCritVaultQuotaBytes,
		UpdatedUTC:          s.now().UTC(),
	}
}

func measureDirBytesBounded(root string, maxFiles int) int64 {
	var total int64
	seen := 0
	_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		seen++
		if seen > maxFiles {
			return fmt.Errorf("file limit reached")
		}
		if info, infoErr := d.Info(); infoErr == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}
