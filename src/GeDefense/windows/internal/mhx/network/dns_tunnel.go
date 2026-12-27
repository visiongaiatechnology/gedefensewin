// STATUS: DIAMANT VGT SUPREME
package network

import (
	"hash/fnv"
	"math"
	"strings"
	"sync"
	"time"
)

// DNS tunnelling analytics ported from Linux 6.3.0 (control/dns_tunnel.go).
// Multi-signal observe-only detector: requires >= 3 simultaneous signals over
// a 5-minute sliding window before emitting DNS_TUNNEL. Never auto-blocks.
const (
	dnsWindowBuckets       = 5
	dnsMaxTrackedDomains   = 2048
	dnsMaxHourDistinct     = 128
	dnsEntropyThreshold    = 3.5
	dnsMinEntropyLabels    = 4
	dnsMinEntropyBytes     = 32
	dnsZipfRatioThreshold  = 3.0
	dnsZipfMinQueries      = 8
	dnsLongFQDNThreshold   = 50
	dnsTXTShareThreshold   = 0.10
	dnsTXTMinQueries       = 20
	dnsHourlyDistinctLimit = 100
	dnsMinSignals          = 3
	dnsTunnelDedupeTTL     = time.Hour
)

// DNSTunnelIncident reports a multi-signal DNS tunneling alert (observe-only).
type DNSTunnelIncident struct {
	RuleID      string    `json:"ruleId"`
	Domain      string    `json:"domain"`
	Signals     []string  `json:"signals"`
	PID         uint32    `json:"pid,omitempty"`
	ObservedUTC time.Time `json:"observedUtc"`
}

type dnsMinuteBucket struct {
	minute    int64
	queries   uint64
	txtNull   uint64
	longFQDNs uint64
	highEnt   uint64
	distinct  map[uint64]struct{}
}

type dnsDomainState struct {
	domain       string
	buckets      [dnsWindowBuckets]dnsMinuteBucket
	hourDistinct map[uint64]time.Time
	lastAlert    time.Time
	lastObserved time.Time
}

// DNSTunnelDetector tracks bounded per-domain query metrics over a 5m window.
type DNSTunnelDetector struct {
	mu      sync.Mutex
	domains map[string]*dnsDomainState
	alerts  []DNSTunnelIncident
	now     func() time.Time
}

// NewDNSTunnelDetector builds a bounded DNS tunneling detector.
func NewDNSTunnelDetector() *DNSTunnelDetector {
	return &DNSTunnelDetector{
		domains: make(map[string]*dnsDomainState, 64),
		now:     time.Now,
	}
}

// Observe ingests a DNS lookup (queryName, optional TXT/NULL type flag) and
// returns an incident only when >= 3 simultaneous tunneling signals fire.
func (d *DNSTunnelDetector) Observe(pid uint32, fqdn string, isTXTOrNULL bool) (DNSTunnelIncident, bool) {
	if d == nil {
		return DNSTunnelIncident{}, false
	}
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	if clean == "" || len(clean) > 253 {
		return DNSTunnelIncident{}, false
	}
	regDomain := registrableDomainHeuristic(clean)
	if regDomain == "" {
		return DNSTunnelIncident{}, false
	}
	now := d.now().UTC()
	minute := now.Unix() / 60

	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.domains) >= dnsMaxTrackedDomains {
		d.evictOldestLocked()
	}
	st, ok := d.domains[regDomain]
	if !ok {
		st = &dnsDomainState{
			domain:       regDomain,
			hourDistinct: make(map[uint64]time.Time, 32),
		}
		d.domains[regDomain] = st
	}
	st.lastObserved = now

	slot := int(minute % dnsWindowBuckets)
	b := &st.buckets[slot]
	if b.minute != minute {
		b.minute = minute
		b.queries = 0
		b.txtNull = 0
		b.longFQDNs = 0
		b.highEnt = 0
		b.distinct = make(map[uint64]struct{}, 16)
	}
	if b.distinct == nil {
		b.distinct = make(map[uint64]struct{}, 16)
	}

	b.queries++
	if isTXTOrNULL {
		b.txtNull++
	}
	if len(clean) > dnsLongFQDNThreshold {
		b.longFQDNs++
	}
	sub := strings.TrimSuffix(strings.TrimSuffix(clean, regDomain), ".")
	if shannonEntropyBits(sub) > dnsEntropyThreshold && strings.Count(clean, ".")+1 >= dnsMinEntropyLabels && len(sub) >= dnsMinEntropyBytes {
		b.highEnt++
	}
	subHash := hashSubdomain(sub)
	if len(b.distinct) < dnsMaxHourDistinct {
		b.distinct[subHash] = struct{}{}
	}
	for k, ts := range st.hourDistinct {
		if now.Sub(ts) > time.Hour {
			delete(st.hourDistinct, k)
		}
	}
	if len(st.hourDistinct) < dnsMaxHourDistinct {
		st.hourDistinct[subHash] = now
	}

	signals := d.evaluateSignalsLocked(st, minute)
	if len(signals) < dnsMinSignals {
		return DNSTunnelIncident{}, false
	}
	if !st.lastAlert.IsZero() && now.Sub(st.lastAlert) < dnsTunnelDedupeTTL {
		return DNSTunnelIncident{}, false
	}
	st.lastAlert = now
	inc := DNSTunnelIncident{
		RuleID:      "XDR.DNS_TUNNEL",
		Domain:      regDomain,
		Signals:     signals,
		PID:         pid,
		ObservedUTC: now,
	}
	d.alerts = append(d.alerts, inc)
	if len(d.alerts) > 128 {
		copy(d.alerts, d.alerts[len(d.alerts)-128:])
		d.alerts = d.alerts[:128]
	}
	return inc, true
}

// Alerts returns a snapshot of emitted observe-only DNS tunnel alerts.
func (d *DNSTunnelDetector) Alerts() []DNSTunnelIncident {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]DNSTunnelIncident, len(d.alerts))
	copy(out, d.alerts)
	return out
}

func (d *DNSTunnelDetector) evaluateSignalsLocked(st *dnsDomainState, curMinute int64) []string {
	var totalQ, totalTXT, totalLong, totalEnt uint64
	distinctUnion := make(map[uint64]struct{}, 64)
	for i := range st.buckets {
		b := &st.buckets[i]
		if curMinute-b.minute >= dnsWindowBuckets {
			continue
		}
		totalQ += b.queries
		totalTXT += b.txtNull
		totalLong += b.longFQDNs
		totalEnt += b.highEnt
		for k := range b.distinct {
			distinctUnion[k] = struct{}{}
		}
	}
	var signals []string
	if totalEnt > 0 {
		signals = append(signals, "high_subdomain_entropy")
	}
	if totalQ >= dnsZipfMinQueries {
		expected := math.Sqrt(float64(totalQ))
		if expected < 1 {
			expected = 1
		}
		if float64(len(distinctUnion))/expected >= dnsZipfRatioThreshold {
			signals = append(signals, "zipf_subdomain_spread")
		}
	}
	if totalLong > 0 {
		signals = append(signals, "long_fqdn")
	}
	if totalQ >= dnsTXTMinQueries && float64(totalTXT)/float64(totalQ) > dnsTXTShareThreshold {
		signals = append(signals, "txt_null_ratio")
	}
	if len(st.hourDistinct) > dnsHourlyDistinctLimit {
		signals = append(signals, "hourly_distinct_exceeded")
	}
	return signals
}

func (d *DNSTunnelDetector) evictOldestLocked() {
	var oldestKey string
	var oldest time.Time
	for k, st := range d.domains {
		if oldestKey == "" || st.lastObserved.Before(oldest) {
			oldestKey = k
			oldest = st.lastObserved
		}
	}
	if oldestKey != "" {
		delete(d.domains, oldestKey)
	}
}

func registrableDomainHeuristic(fqdn string) string {
	parts := strings.Split(fqdn, ".")
	if len(parts) < 2 {
		return fqdn
	}
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}

func shannonEntropyBits(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	total := float64(len(s))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func hashSubdomain(sub string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(sub))
	return h.Sum64()
}
