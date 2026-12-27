// STATUS: DIAMANT VGT SUPREME
package mhx

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

type fakeKineticWFP struct {
	lastPrefixes []netip.Prefix
	calls        int
	closed       bool
}

func (f *fakeKineticWFP) SyncInboundBlocks(_ context.Context, prefixes []netip.Prefix) (int, error) {
	f.calls++
	f.lastPrefixes = append([]netip.Prefix(nil), prefixes...)
	return len(prefixes), nil
}

func (f *fakeKineticWFP) Close() error {
	f.closed = true
	return nil
}

func TestKineticInboundBlockerSafetyAndTTL(t *testing.T) {
	mgmt := map[netip.Addr]struct{}{netip.MustParseAddr("10.0.2.2"): {}}
	protected := []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")}

	if isKineticBlockSafe(netip.MustParseAddr("127.0.0.1"), protected, mgmt) {
		t.Fatal("loopback must never be blocked")
	}
	if isKineticBlockSafe(netip.MustParseAddr("10.0.2.2"), protected, mgmt) {
		t.Fatal("active management peer must never be blocked")
	}
	if isKineticBlockSafe(netip.MustParseAddr("10.99.1.5"), protected, mgmt) {
		t.Fatal("protected prefix must never be blocked")
	}
	if isKineticBlockSafe(netip.MustParseAddr("169.254.1.10"), protected, mgmt) {
		t.Fatal("link-local must never be blocked")
	}
	attacker := netip.MustParseAddr("203.0.113.10")
	if !isKineticBlockSafe(attacker, protected, mgmt) {
		t.Fatal("non-protected attacker IP should be eligible for kinetic block")
	}

	fake := &fakeKineticWFP{}
	blocker := newKineticInboundBlocker(fake)
	now := time.Now().UTC()
	installed, count, err := blocker.block(context.Background(), attacker, now)
	if err != nil || !installed || count != 1 || fake.calls != 1 {
		t.Fatalf("expected initial WFP block install, got installed=%v count=%d calls=%d err=%v", installed, count, fake.calls, err)
	}
	// Repeat hit within TTL refreshes expiry without redundant WFP sync.
	installed, _, err = blocker.block(context.Background(), attacker, now.Add(time.Minute))
	if err != nil || installed || fake.calls != 1 {
		t.Fatalf("expected dedup refresh, got installed=%v calls=%d err=%v", installed, fake.calls, err)
	}
	if err := blocker.Close(); err != nil || !fake.closed {
		t.Fatalf("expected clean close, err=%v closed=%v", err, fake.closed)
	}
}
