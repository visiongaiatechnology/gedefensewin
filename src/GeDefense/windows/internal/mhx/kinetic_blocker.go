// STATUS: DIAMANT VGT SUPREME
package mhx

import (
	"context"
	"net/netip"
	"sort"
	"sync"
	"time"
)

const (
	kineticBlockTTL         = 10 * time.Minute
	maxKineticBlockedPeers  = 64
	kineticWFPSyncTimeout   = 5 * time.Second
)

type kineticWFPSyncer interface {
	SyncInboundBlocks(ctx context.Context, prefixes []netip.Prefix) (int, error)
	Close() error
}

// kineticInboundBlocker maintains a bounded, TTL-expiring set of remote IPs
// blocked dynamically via Windows Filtering Platform (ALE_AUTH_RECV_ACCEPT)
// after crossing Kinetic's inbound scan/burst thresholds.
type kineticInboundBlocker struct {
	mu      sync.Mutex
	entries map[netip.Addr]time.Time
	wfp     kineticWFPSyncer
}

func newKineticInboundBlocker(wfp kineticWFPSyncer) *kineticInboundBlocker {
	return &kineticInboundBlocker{
		entries: make(map[netip.Addr]time.Time, 16),
		wfp:     wfp,
	}
}

// isKineticBlockSafe enforces hard anti-self-lockout invariants before any
// dynamic inbound WFP block filter may be installed.
func isKineticBlockSafe(addr netip.Addr, protectedPrefixes []netip.Prefix, activeMgmtPeers map[netip.Addr]struct{}) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return false
	}
	if _, mgmt := activeMgmtPeers[addr]; mgmt {
		return false
	}
	for _, p := range protectedPrefixes {
		if p.IsValid() && p.Contains(addr) {
			return false
		}
	}
	return true
}

func (b *kineticInboundBlocker) block(ctx context.Context, addr netip.Addr, now time.Time) (installed bool, filterCount int, err error) {
	if b == nil {
		return false, 0, nil
	}
	addr = addr.Unmap()
	b.mu.Lock()
	b.pruneLocked(now)
	if exp, exists := b.entries[addr]; exists && exp.After(now) {
		b.entries[addr] = now.Add(kineticBlockTTL)
		b.mu.Unlock()
		return false, 0, nil
	}
	if len(b.entries) >= maxKineticBlockedPeers {
		b.evictOldestLocked()
	}
	b.entries[addr] = now.Add(kineticBlockTTL)
	prefixes := b.prefixesLocked()
	wfp := b.wfp
	b.mu.Unlock()

	if wfp == nil {
		return true, len(prefixes), nil
	}
	syncCtx, cancel := context.WithTimeout(ctx, kineticWFPSyncTimeout)
	defer cancel()
	count, err := wfp.SyncInboundBlocks(syncCtx, prefixes)
	if err != nil {
		b.mu.Lock()
		delete(b.entries, addr)
		b.mu.Unlock()
		return false, 0, err
	}
	return true, count, nil
}

func (b *kineticInboundBlocker) pruneLocked(now time.Time) {
	for ip, exp := range b.entries {
		if !exp.After(now) {
			delete(b.entries, ip)
		}
	}
}

func (b *kineticInboundBlocker) evictOldestLocked() {
	var oldestIP netip.Addr
	var oldestExp time.Time
	first := true
	for ip, exp := range b.entries {
		if first || exp.Before(oldestExp) {
			oldestIP = ip
			oldestExp = exp
			first = false
		}
	}
	if !first {
		delete(b.entries, oldestIP)
	}
}

func (b *kineticInboundBlocker) prefixesLocked() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(b.entries))
	for ip := range b.entries {
		bits := 32
		if ip.Is6() {
			bits = 128
		}
		out = append(out, netip.PrefixFrom(ip, bits))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

func (b *kineticInboundBlocker) Close() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	b.entries = make(map[netip.Addr]time.Time)
	wfp := b.wfp
	b.mu.Unlock()
	if wfp == nil {
		return nil
	}
	return wfp.Close()
}
