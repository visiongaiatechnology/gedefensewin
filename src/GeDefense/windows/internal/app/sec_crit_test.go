// STATUS: DIAMANT VGT SUPREME
package app

import (
	"testing"
	"time"
)

func TestSecCritDistinguishesBulkSuppressionFromCriticalDrop(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	tr := newSecCritTracker()
	tr.now = func() time.Time { return now }

	if !tr.recordBulkSuppressed(50) {
		t.Fatal("expected initial bulk flood alert")
	}
	if tr.recordBulkSuppressed(10) {
		t.Fatal("expected flood alert rate-limit inside 5m window")
	}
	rep := tr.status(t.TempDir())
	if rep.Degraded || !rep.FloodSuppression || !rep.QuotaHealthy {
		t.Fatalf("pure bulk suppression must not degrade critical posture: %+v", rep)
	}

	for i := 0; i <= SecCritCriticalRingCap; i++ {
		tr.recordCritical("crit")
	}
	rep = tr.status(t.TempDir())
	if !rep.Degraded || rep.CriticalDrops != 1 {
		t.Fatalf("critical drop must degrade status: %+v", rep)
	}
}
