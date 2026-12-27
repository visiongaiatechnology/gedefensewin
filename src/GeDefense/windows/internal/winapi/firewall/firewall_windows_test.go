// STATUS: PLATIN VGT SUPREME
//go:build windows

package firewall

import (
	"context"
	"strings"
	"testing"
	"time"
)

func testProgramRule(name, program string) FirewallProgramRule {
	return FirewallProgramRule{
		Name:        name,
		Description: "GeDefense sovereign allow for " + program,
		Program:     program,
		Group:       "VGT GeDefense Sovereign Allows",
	}
}

func testRuleState(name, program string) FirewallRuleState {
	return FirewallRuleState{
		Name:      name,
		Program:   program,
		Group:     "VGT GeDefense Sovereign Allows",
		Direction: fwDirectionOut,
		Action:    fwActionAllow,
		Protocol:  fwProtocolAny,
		Enabled:   true,
	}
}

func TestFirewallRuleDiffConvergedStateIsEmpty(t *testing.T) {
	desired := []FirewallProgramRule{
		testProgramRule("allow-a", `C:\Tools\a.exe`),
		testProgramRule("allow-b", `C:\Tools\b.exe`),
	}
	actual := []FirewallRuleState{
		testRuleState("legacy-name-a", `c:\tools\A.EXE`),
		testRuleState("allow-b", `C:\Tools\b.exe`),
	}
	diff, err := BuildFirewallRuleDiff(actual, desired)
	if err != nil {
		t.Fatalf("diff rejected converged state: %v", err)
	}
	if len(diff.Add) != 0 || len(diff.Remove) != 0 {
		t.Fatalf("converged state produced mutations: add=%d remove=%d", len(diff.Add), len(diff.Remove))
	}
	if diff.Unchanged != 2 {
		t.Fatalf("unchanged = %d, want 2", diff.Unchanged)
	}
}

func TestFirewallRuleDiffRepairsDrift(t *testing.T) {
	desired := []FirewallProgramRule{
		testProgramRule("allow-a", `C:\Tools\a.exe`),
		testProgramRule("allow-c", `C:\Tools\c.exe`),
	}
	actual := []FirewallRuleState{
		testRuleState("allow-a", `C:\Tools\a.exe`),
		testRuleState("stale-b", `C:\Tools\b.exe`),
	}
	diff, err := BuildFirewallRuleDiff(actual, desired)
	if err != nil {
		t.Fatalf("diff failed: %v", err)
	}
	if len(diff.Add) != 1 || NormalizeFirewallProgram(diff.Add[0].Program) != `c:\tools\c.exe` {
		t.Fatalf("add = %+v, want c.exe only", diff.Add)
	}
	if len(diff.Remove) != 1 || diff.Remove[0].Name != "stale-b" {
		t.Fatalf("remove = %+v, want stale-b only", diff.Remove)
	}
	if diff.Unchanged != 1 {
		t.Fatalf("unchanged = %d, want 1", diff.Unchanged)
	}
}

func TestFirewallRuleDiffRemovesNonConformingRules(t *testing.T) {
	desired := []FirewallProgramRule{testProgramRule("allow-a", `C:\Tools\a.exe`)}
	nonConforming := testRuleState("wrong-direction", `C:\Tools\a.exe`)
	nonConforming.Direction = fwDirectionIn
	diff, err := BuildFirewallRuleDiff([]FirewallRuleState{nonConforming}, desired)
	if err != nil {
		t.Fatalf("diff failed: %v", err)
	}
	if len(diff.Remove) != 1 || len(diff.Add) != 1 {
		t.Fatalf("drift repair = add=%d remove=%d, want 1/1", len(diff.Add), len(diff.Remove))
	}
}

func TestFirewallRuleDiffRejectsInvalidDesiredState(t *testing.T) {
	cases := []struct {
		name    string
		desired []FirewallProgramRule
	}{
		{"relative program", []FirewallProgramRule{testProgramRule("allow", `Tools\a.exe`)}},
		{"non executable", []FirewallProgramRule{testProgramRule("allow", `C:\Tools\a.dll`)}},
		{"control character", []FirewallProgramRule{testProgramRule("allow", "C:\\Tools\\a\x00.exe")}},
		{"duplicate program", []FirewallProgramRule{testProgramRule("allow-a", `C:\Tools\a.exe`), testProgramRule("allow-b", `C:\Tools\A.exe`)}},
		{"duplicate name", []FirewallProgramRule{testProgramRule("allow", `C:\Tools\a.exe`), testProgramRule("ALLOW", `C:\Tools\b.exe`)}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := BuildFirewallRuleDiff(nil, testCase.desired); err == nil {
				t.Fatal("invalid desired state was accepted")
			}
		})
	}
}

func TestFirewallRuleFingerprintTracksQualifiedPrograms(t *testing.T) {
	group := "VGT GeDefense Sovereign Allows"
	a := testRuleState("a", `C:\Tools\a.exe`)
	b := testRuleState("b", `C:\Tools\b.exe`)
	first := FirewallRuleFingerprint([]FirewallRuleState{a, b}, group)
	second := FirewallRuleFingerprint([]FirewallRuleState{b}, group)
	if first == second {
		t.Fatal("fingerprint did not change when a rule disappeared")
	}
	reordered := FirewallRuleFingerprint([]FirewallRuleState{b, a}, group)
	if first != reordered {
		t.Fatal("fingerprint depends on enumeration order")
	}
	disabled := a
	disabled.Enabled = false
	if FirewallRuleFingerprint([]FirewallRuleState{disabled, b}, group) != second {
		t.Fatal("disabled rule must not contribute to the qualified fingerprint")
	}
}

// TestFirewallRulesNativeReadOnly proves the native COM read path works on a
// real Windows host without mutating a single rule.
func TestFirewallRulesNativeReadOnly(t *testing.T) {
	engine := NewFirewallEngine()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	group := "VGT GeDefense Sovereign Allows"
	started := time.Now()
	rules, err := engine.ProgramRules(ctx, group)
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("native firewall read failed: %v", err)
	}
	for _, rule := range rules {
		if !strings.EqualFold(rule.Group, group) {
			t.Fatalf("group filter leaked foreign rule %q (%q)", rule.Name, rule.Group)
		}
	}
	t.Logf("native firewall read: %d owned rules in %s", len(rules), elapsed)

	actions, actionErr := engine.DefaultOutboundActions(ctx)
	if actionErr != nil {
		t.Fatalf("native firewall profile read failed: %v", actionErr)
	}
	if actions.Domain < 0 || actions.Private < 0 || actions.Public < 0 {
		t.Fatalf("invalid default outbound actions: %+v", actions)
	}

	// A second read must be byte-for-byte identical: this is the read side of the
	// idempotent Soll/Ist contract and proves the check does not mutate state.
	second, secondErr := engine.ProgramRules(ctx, group)
	if secondErr != nil {
		t.Fatalf("second native firewall read failed: %v", secondErr)
	}
	if FirewallRuleFingerprint(rules, group) != FirewallRuleFingerprint(second, group) {
		t.Fatal("two consecutive read-only reconciliations returned different state")
	}
}

func TestFirewallMutationPlanRemovesNameCollisionsBeforeAdd(t *testing.T) {
	desired := []FirewallProgramRule{testProgramRule("VGT-SOV-ALLOW-collision", `C:\Tools\a.exe`)}
	nonConforming := testRuleState("VGT-SOV-ALLOW-collision", `C:\Tools\a.exe`)
	nonConforming.Direction = fwDirectionIn
	diff, err := BuildFirewallRuleDiff([]FirewallRuleState{nonConforming}, desired)
	if err != nil {
		t.Fatalf("diff failed: %v", err)
	}
	plan := buildFirewallMutationPlan(diff)
	if len(plan.RemoveFirst) != 1 || plan.RemoveFirst[0].Name != "VGT-SOV-ALLOW-collision" {
		t.Fatalf("collision must be removed before the add: plan=%+v", plan)
	}
	if len(plan.Add) != 1 || len(plan.RemoveLast) != 0 {
		t.Fatalf("unexpected collision plan: %+v", plan)
	}

	stale := testRuleState("legacy-stale", `C:\Tools\b.exe`)
	diff, err = BuildFirewallRuleDiff([]FirewallRuleState{stale}, desired)
	if err != nil {
		t.Fatalf("diff failed: %v", err)
	}
	plan = buildFirewallMutationPlan(diff)
	if len(plan.RemoveFirst) != 0 || len(plan.RemoveLast) != 1 || plan.RemoveLast[0].Name != "legacy-stale" {
		t.Fatalf("unrelated stale rule must be removed after the add: %+v", plan)
	}

}

func TestFirewallRuleValidationRejectsHostileGroup(t *testing.T) {
	for _, group := range []string{"", strings.Repeat("g", 129), "group\r\ninjected", "group\x00"} {
		if err := validateFirewallGroup(group); err == nil {
			t.Fatalf("hostile group %q was accepted", group)
		}
	}
}
