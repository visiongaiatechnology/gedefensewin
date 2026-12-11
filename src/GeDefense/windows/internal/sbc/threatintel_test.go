// STATUS: DIAMANT VGT SUPREME
package sbc

import (
	"testing"

	"github.com/visiongaiatechnology/gedefense/windows/internal/gief"
)

func TestObserveThreatIntelligenceRejectsUnboundedInputs(t *testing.T) {
	engine := NewFusionEngine(DefaultHalfLifeMin)
	if _, multi := engine.ObserveThreatIntelligence("", gief.TIKindWriteVMRemote, ""); multi {
		t.Fatal("empty entity key must be rejected")
	}
	if ctx, multi := engine.ObserveThreatIntelligence("pid:1234", "bogus-kind", ""); multi || len(ctx.Families) != 0 {
		t.Fatalf("unknown TI kind must not enter the correlation graph: %+v", ctx)
	}
	if _, multi := engine.ObserveThreatIntelligence("   ", gief.TIKindSuspendThread, ""); multi {
		t.Fatal("blank entity key must be rejected")
	}
}

func TestObserveThreatIntelligenceCorroboratesAcrossFamilies(t *testing.T) {
	engine := NewFusionEngine(DefaultHalfLifeMin)
	ctx, multi := engine.ObserveThreatIntelligence("pid:4321", gief.TIKindWriteVMRemote, "")
	if multi || len(ctx.Families) != 1 || ctx.Families[0] != gief.SBCFamilyExecution {
		t.Fatalf("first TI observation unexpected: %+v", ctx)
	}
	ctx, multi = engine.ObserveThreatIntelligence("pid:4321", gief.TIKindDeviceEvents, "")
	if !multi || len(ctx.Families) != 2 {
		t.Fatalf("expected multi-family corroboration, got %+v", ctx)
	}
	if !engine.AllowsAutoContainment("pid:4321") {
		t.Fatal("multi-family TI evidence must satisfy the containment gate")
	}
}

func TestObserveThreatIntelligenceCredentialAttribution(t *testing.T) {
	engine := NewFusionEngine(DefaultHalfLifeMin)
	ctx, _ := engine.ObserveThreatIntelligence(`c:\windows\system32\lsass.exe`, gief.TIKindWriteVMRemote, `C:\Windows\System32\lsass.exe`)
	if len(ctx.Families) != 1 || ctx.Families[0] != gief.SBCFamilyCredential {
		t.Fatalf("lsass remote-write must map to credential family: %+v", ctx)
	}
}
