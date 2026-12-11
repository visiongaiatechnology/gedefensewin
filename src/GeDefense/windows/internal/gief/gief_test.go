// STATUS: DIAMANT VGT SUPREME
package gief

import (
	"strings"
	"testing"
)

func TestClosedSBCFamilyVocabularyAndBounds(t *testing.T) {
	families := []string{
		SBCFamilyProvenance, SBCFamilyExecution, SBCFamilyKernel,
		SBCFamilyCredential, SBCFamilyC2, SBCFamilyPersistence,
		SBCFamilyEvasion, SBCFamilyEvidence,
	}
	for _, f := range families {
		if !IsValidFamily(f) {
			t.Fatalf("expected valid SBC family %q", f)
		}
	}
	if IsValidFamily("SBC-KERNEL-03") || IsValidFamily("SBC-UNKNOWN-99") {
		t.Fatal("typo/unknown SBC family must be rejected")
	}

	many := make([]string, 20)
	for i := range many {
		many[i] = strings.Repeat("x", MaxTextBytes+50)
	}
	env, err := NewEnvelope(WindowsTrackACapability(true, false, false), SBCFamilyCredential, many, many, many, []string{"etw_ti_unsupported"}, nil)
	if err != nil {
		t.Fatalf("NewEnvelope failed: %v", err)
	}
	if env.Version != Version || env.Capability.Level != LevelPartial || env.Capability.Reason != "etw_ti_unsupported" {
		t.Fatalf("unexpected envelope honesty metadata: %+v", env)
	}
	if len(env.Stages) != MaxStages || len(env.Stages[0]) != MaxTextBytes {
		t.Fatalf("bounds not enforced: stages=%d itemLen=%d", len(env.Stages), len(env.Stages[0]))
	}
}

func TestMapWindowsSignal(t *testing.T) {
	if got := MapWindowsSignal("lsass-access", ""); got != SBCFamilyCredential {
		t.Fatalf("lsass -> %q", got)
	}
	if got := MapWindowsSignal("byovd", ""); got != SBCFamilyKernel {
		t.Fatalf("byovd -> %q", got)
	}
	if got := MapWindowsSignal("persistence", "COM_CLSID_HIJACK"); got != SBCFamilyPersistence {
		t.Fatalf("persistence -> %q", got)
	}
	if got := MapWindowsSignal("mhx", "AMSI_PATCH"); got != SBCFamilyEvasion {
		t.Fatalf("amsi -> %q", got)
	}
	if got := MapWindowsSignal("styx", "STYX.BEACON.PERIODIC"); got != SBCFamilyC2 {
		t.Fatalf("styx -> %q", got)
	}
}
