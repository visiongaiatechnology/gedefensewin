// STATUS: DIAMANT VGT SUPREME
package network

import (
	"fmt"
	"testing"
	"time"
)

func TestDNSTunnelRequiresThreeSimultaneousSignals(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	det := NewDNSTunnelDetector()
	det.now = func() time.Time { return now }

	// Normal short lookups must never trigger.
	if _, fired := det.Observe(101, "api.github.com", false); fired {
		t.Fatal("benign single lookup must not alert")
	}

	// Simulate tunneling: long + high-entropy + unique subdomains across 25 queries.
	var alerted bool
	for i := 0; i < 25; i++ {
		sub := fmt.Sprintf("a9z8x7c6v5b4n3m2k1j0h9g8f7d6s5p%02d.%02x9q8w7e.tunnel.evil.example", i, i*17)
		if inc, fired := det.Observe(202, sub, i%2 == 0); fired {
			alerted = true
			if inc.RuleID != "XDR.DNS_TUNNEL" || len(inc.Signals) < 3 {
				t.Fatalf("unexpected DNS tunnel incident: %+v", inc)
			}
		}
	}
	if !alerted {
		t.Fatal("expected 3+ signal DNS tunnel incident")
	}
}
