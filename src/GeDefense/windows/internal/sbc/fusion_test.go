// STATUS: DIAMANT VGT SUPREME
package sbc

import (
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/gief"
)

func TestFusionRequiresMultiDomainCorroborationAndDecays(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	engine := NewFusionEngine(30)
	engine.now = func() time.Time { return now }

	ctx, multi := engine.Observe(`c:\temp\implant.exe`, gief.SBCFamilyExecution, 1.0)
	if multi || len(ctx.Families) != 1 || engine.AllowsAutoContainment(`c:\temp\implant.exe`) {
		t.Fatalf("single family must not satisfy multi-domain gate: %+v", ctx)
	}

	ctx, multi = engine.Observe(`c:\temp\implant.exe`, gief.SBCFamilyCredential, 1.0)
	if !multi || len(ctx.Families) != 2 || !engine.AllowsAutoContainment(`c:\temp\implant.exe`) {
		t.Fatalf("two distinct families should satisfy multi-domain gate: %+v", ctx)
	}

	// After 4 hours (8 half-lives), decayed score collapses below threshold.
	now = now.Add(4 * time.Hour)
	if engine.AllowsAutoContainment(`c:\temp\implant.exe`) {
		t.Fatal("expected decayed entity to fall below corroboration gate")
	}
}
