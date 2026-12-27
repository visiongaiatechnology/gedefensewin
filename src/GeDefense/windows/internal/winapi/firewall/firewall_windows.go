// STATUS: PLATIN VGT SUPREME
//go:build windows

package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// FirewallProgramRule is the desired state of one outbound program allow rule in
// a named Windows Firewall rule group. The group is owned by GeDefense; no rule
// outside it is ever read for a decision, mutated or removed.
type FirewallProgramRule struct {
	Name        string
	Description string
	Program     string
	Group       string
}

// FirewallRuleState is the read-back of one rule that belongs to the managed
// group. It carries the full property set so non-conforming rules inside the
// owned group can be detected as drift.
type FirewallRuleState struct {
	Name      string
	Program   string
	Group     string
	Direction int32
	Action    int32
	Protocol  int32
	Enabled   bool
}

// FirewallDiff is the pure Soll/Ist difference between the managed group and the
// desired allow rules.
type FirewallDiff struct {
	Add       []FirewallProgramRule
	Remove    []FirewallRuleState
	Unchanged int
}

// FirewallSyncResult reports one idempotent reconciliation pass.
type FirewallSyncResult struct {
	Group              string
	Desired            int
	Rules              int
	Added              int
	Removed            int
	Unchanged          int
	Mutated            bool
	DesiredFingerprint string
	ActualFingerprint  string
}

// FirewallProfileActions is the effective default outbound action per Windows
// Firewall profile (NET_FW_ACTION_ALLOW = 1, NET_FW_ACTION_BLOCK = 0).
type FirewallProfileActions struct {
	Domain  int32
	Private int32
	Public  int32
}

// FirewallProfileSnapshot is the read-back of one firewall profile that the MHX
// network baseline is compared against.
type FirewallProfileSnapshot struct {
	Name            string
	Enabled         bool
	DefaultInbound  int32
	DefaultOutbound int32
}

// AllBlocked reports whether every firewall profile blocks outbound traffic by
// default, which is the read-back precondition of the sovereign MHX mode.
func (a FirewallProfileActions) AllBlocked() bool {
	return a.Domain == fwActionBlock && a.Private == fwActionBlock && a.Public == fwActionBlock
}

// FirewallEngine owns native Windows Firewall rule reconciliation. Every public
// method is independent and may be called concurrently; each call opens its own
// short-lived COM apartment on a locked OS thread.
type FirewallEngine struct {
	mu sync.Mutex
}

// NewFirewallEngine creates the native firewall controller.
func NewFirewallEngine() *FirewallEngine {
	return &FirewallEngine{}
}

func validateFirewallGroup(group string) error {
	group = strings.TrimSpace(group)
	if group == "" || len(group) > 128 {
		return errors.New("winapi firewall: rule group must be 1..128 characters")
	}
	if strings.ContainsAny(group, "\x00\r\n") {
		return errors.New("winapi firewall: rule group contains control characters")
	}
	return nil
}

func validateFirewallProgramRule(spec FirewallProgramRule) error {
	if spec.Name == "" || len(spec.Name) > 200 {
		return errors.New("winapi firewall: rule name must be 1..200 characters")
	}
	if strings.ContainsAny(spec.Name, "\x00\r\n") {
		return errors.New("winapi firewall: rule name contains control characters")
	}
	if len(spec.Description) > 512 || strings.ContainsAny(spec.Description, "\x00\r\n") {
		return errors.New("winapi firewall: rule description rejected")
	}
	if err := validateFirewallGroup(spec.Group); err != nil {
		return err
	}
	program := strings.TrimSpace(spec.Program)
	if len(program) < 4 || len(program) > 1024 || !filepath.IsAbs(program) {
		return errors.New("winapi firewall: rule program must be an absolute bounded path")
	}
	if !strings.EqualFold(filepath.Ext(program), ".exe") {
		return errors.New("winapi firewall: rule program must be an executable")
	}
	if strings.ContainsAny(program, "\x00\r\n") {
		return errors.New("winapi firewall: rule program contains control characters")
	}
	return nil
}

// NormalizeFirewallProgram returns the comparison key for one program path.
func NormalizeFirewallProgram(program string) string {
	cleaned := strings.TrimSpace(program)
	if cleaned == "" {
		return ""
	}
	return strings.ToLower(filepath.Clean(cleaned))
}

func firewallRuleQualifies(state FirewallRuleState) bool {
	return state.Direction == fwDirectionOut &&
		state.Action == fwActionAllow &&
		state.Protocol == fwProtocolAny &&
		state.Enabled
}

// BuildFirewallRuleDiff is the pure Soll/Ist comparison. It never mutates state
// and is the unit under test for the idempotence contract: an already converged
// group yields an empty diff.
func BuildFirewallRuleDiff(actual []FirewallRuleState, desired []FirewallProgramRule) (FirewallDiff, error) {
	var diff FirewallDiff
	if len(desired) > fwMaxFirewallRules {
		return diff, fmt.Errorf("winapi firewall: desired rule count %d exceeds %d", len(desired), fwMaxFirewallRules)
	}
	desiredByProgram := make(map[string]FirewallProgramRule, len(desired))
	desiredNames := make(map[string]struct{}, len(desired))
	for _, spec := range desired {
		if err := validateFirewallProgramRule(spec); err != nil {
			return diff, err
		}
		key := NormalizeFirewallProgram(spec.Program)
		if _, duplicate := desiredByProgram[key]; duplicate {
			return diff, fmt.Errorf("winapi firewall: duplicate desired program %q", spec.Program)
		}
		nameKey := strings.ToLower(spec.Name)
		if _, duplicate := desiredNames[nameKey]; duplicate {
			return diff, fmt.Errorf("winapi firewall: duplicate desired rule name %q", spec.Name)
		}
		desiredNames[nameKey] = struct{}{}
		desiredByProgram[key] = spec
	}

	matched := make(map[string]struct{}, len(desired))
	for _, state := range actual {
		key := NormalizeFirewallProgram(state.Program)
		_, wanted := desiredByProgram[key]
		if wanted && firewallRuleQualifies(state) {
			if _, alreadyMatched := matched[key]; !alreadyMatched {
				matched[key] = struct{}{}
				diff.Unchanged++
				continue
			}
		}
		diff.Remove = append(diff.Remove, state)
	}
	for key, spec := range desiredByProgram {
		if _, ok := matched[key]; ok {
			continue
		}
		diff.Add = append(diff.Add, spec)
	}
	sort.Slice(diff.Add, func(i, j int) bool {
		return NormalizeFirewallProgram(diff.Add[i].Program) < NormalizeFirewallProgram(diff.Add[j].Program)
	})
	sort.Slice(diff.Remove, func(i, j int) bool {
		return strings.ToLower(diff.Remove[i].Name) < strings.ToLower(diff.Remove[j].Name)
	})
	return diff, nil
}

// FirewallRuleFingerprint hashes the qualified rule set of one group. Equal
// fingerprints prove the desired and actual states are identical.
func FirewallRuleFingerprint(rules []FirewallRuleState, group string) string {
	lines := make([]string, 0, len(rules))
	for _, state := range rules {
		if !firewallRuleQualifies(state) {
			continue
		}
		lines = append(lines, fmt.Sprintf("%s|%d|%d|%d", NormalizeFirewallProgram(state.Program), state.Direction, state.Action, state.Protocol))
	}
	sort.Strings(lines)
	digest := sha256.New()
	digest.Write([]byte(strings.ToLower(strings.TrimSpace(group))))
	digest.Write([]byte{0})
	for _, line := range lines {
		digest.Write([]byte(line))
		digest.Write([]byte{0})
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// ProgramRules reads every rule of the managed group without mutating anything.
func (e *FirewallEngine) ProgramRules(ctx context.Context, group string) ([]FirewallRuleState, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := validateFirewallGroup(group); err != nil {
		return nil, err
	}
	var states []FirewallRuleState
	err := fwRunInCOM(func() error {
		policy, openErr := fwOpenPolicy2()
		if openErr != nil {
			return openErr
		}
		defer policy.release()
		rules, rulesErr := policy.rules()
		if rulesErr != nil {
			return rulesErr
		}
		defer rules.release()
		records, enumerateErr := fwEnumerateGroupRules(ctx, rules, group)
		if enumerateErr != nil {
			return enumerateErr
		}
		states = firewallRuleStates(records, group)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return states, nil
}

func firewallRuleStates(records []fwRuleRecord, group string) []FirewallRuleState {
	states := make([]FirewallRuleState, 0, len(records))
	for _, record := range records {
		if !strings.EqualFold(strings.TrimSpace(record.Group), group) {
			continue
		}
		states = append(states, FirewallRuleState{
			Name:      record.Name,
			Program:   record.Program,
			Group:     record.Group,
			Direction: record.Direction,
			Action:    record.Action,
			Protocol:  record.Protocol,
			Enabled:   record.Enabled,
		})
	}
	return states
}

// firewallMutationPlan orders one reconciliation pass. Rules that a desired rule
// would collide with (same deterministic name) or that are non-conforming twins
// of a desired program must be removed before the add, otherwise the

// INetFwRules name uniqueness makes the add fail forever. All other stale rules
// are removed after the adds so the sovereign permit path never shrinks first.
type firewallMutationPlan struct {
	RemoveFirst []FirewallRuleState
	Add         []FirewallProgramRule
	RemoveLast  []FirewallRuleState
}

func buildFirewallMutationPlan(diff FirewallDiff) firewallMutationPlan {
	plan := firewallMutationPlan{Add: append([]FirewallProgramRule(nil), diff.Add...)}
	addNames := make(map[string]struct{}, len(diff.Add))
	desiredPrograms := make(map[string]struct{}, len(diff.Add))
	for _, spec := range diff.Add {
		addNames[strings.ToLower(spec.Name)] = struct{}{}
		desiredPrograms[NormalizeFirewallProgram(spec.Program)] = struct{}{}
	}
	for _, stale := range diff.Remove {
		_, nameCollision := addNames[strings.ToLower(stale.Name)]
		_, programTwin := desiredPrograms[NormalizeFirewallProgram(stale.Program)]
		if nameCollision || programTwin {
			plan.RemoveFirst = append(plan.RemoveFirst, stale)
			continue
		}
		plan.RemoveLast = append(plan.RemoveLast, stale)
	}
	return plan
}

// SyncProgramAllowRules reconciles the managed group to desired with one
// idempotent pass: unchanged state causes zero mutations, a real drift adds only
// missing rules and removes only stale rules. The pass reads its own result back
// and fails sealed when the read-back does not match the desired fingerprint.
func (e *FirewallEngine) SyncProgramAllowRules(ctx context.Context, group string, desired []FirewallProgramRule) (FirewallSyncResult, error) {
	var result FirewallSyncResult
	if ctx != nil && ctx.Err() != nil {
		return result, ctx.Err()
	}
	if err := validateFirewallGroup(group); err != nil {
		return result, err
	}
	for index := range desired {
		desired[index].Group = group
		if err := validateFirewallProgramRule(desired[index]); err != nil {
			return result, err
		}
	}
	result.Group = group
	result.Desired = len(desired)
	result.DesiredFingerprint = FirewallRuleFingerprint(desiredToStates(desired), group)

	e.mu.Lock()
	defer e.mu.Unlock()

	err := fwRunInCOM(func() error {
		policy, openErr := fwOpenPolicy2()
		if openErr != nil {
			return openErr
		}
		defer policy.release()
		rules, rulesErr := policy.rules()
		if rulesErr != nil {
			return rulesErr
		}
		defer rules.release()

		records, enumerateErr := fwEnumerateGroupRules(ctx, rules, group)
		if enumerateErr != nil {
			return enumerateErr
		}
		actual := firewallRuleStates(records, group)
		result.Rules = len(actual)
		diff, diffErr := BuildFirewallRuleDiff(actual, desired)
		if diffErr != nil {
			return diffErr
		}
		if len(diff.Add) == 0 && len(diff.Remove) == 0 {
			result.Unchanged = diff.Unchanged
			result.ActualFingerprint = FirewallRuleFingerprint(actual, group)
			return nil
		}
		if ctx != nil {
			if contextErr := ctx.Err(); contextErr != nil {
				return contextErr
			}
		}

		plan := buildFirewallMutationPlan(diff)
		added := make([]string, 0, len(plan.Add))
		rollback := func() {
			for _, name := range added {
				_ = fwRemoveRuleByName(rules, name)
			}
		}
		removed := 0
		for _, stale := range plan.RemoveFirst {
			if removeErr := fwRemoveRuleByName(rules, stale.Name); removeErr != nil {
				return removeErr
			}
			removed++
		}
		for _, spec := range plan.Add {
			if addErr := fwAddProgramAllowRule(rules, spec); addErr != nil {
				rollback()
				return addErr
			}
			added = append(added, spec.Name)
		}
		for _, stale := range plan.RemoveLast {
			if removeErr := fwRemoveRuleByName(rules, stale.Name); removeErr != nil {
				rollback()
				return removeErr
			}
			removed++
		}

		readbackRecords, readbackErr := fwEnumerateGroupRules(ctx, rules, group)
		if readbackErr != nil {
			rollback()
			return readbackErr
		}
		readback := firewallRuleStates(readbackRecords, group)
		verifyDiff, verifyErr := BuildFirewallRuleDiff(readback, desired)
		if verifyErr != nil {
			rollback()
			return verifyErr
		}
		if len(verifyDiff.Add) != 0 || len(verifyDiff.Remove) != 0 {
			rollback()
			return fmt.Errorf("winapi firewall: read-back verification failed (missing=%d stale=%d)", len(verifyDiff.Add), len(verifyDiff.Remove))
		}
		result.Added = len(diff.Add)
		result.Removed = removed
		result.Unchanged = verifyDiff.Unchanged
		result.Rules = len(readback)
		result.Mutated = true
		result.ActualFingerprint = FirewallRuleFingerprint(readback, group)
		return nil
	})
	if err != nil {
		return result, err
	}
	if result.DesiredFingerprint != result.ActualFingerprint {
		return result, errors.New("winapi firewall: converged state fingerprint mismatch")
	}
	return result, nil
}

func desiredToStates(desired []FirewallProgramRule) []FirewallRuleState {
	states := make([]FirewallRuleState, 0, len(desired))
	for _, spec := range desired {
		states = append(states, FirewallRuleState{
			Name:      spec.Name,
			Program:   spec.Program,
			Group:     spec.Group,
			Direction: fwDirectionOut,
			Action:    fwActionAllow,
			Protocol:  fwProtocolAny,
			Enabled:   true,
		})
	}
	return states
}

// DefaultOutboundActions reads the effective default outbound action of all
// three firewall profiles.
func (e *FirewallEngine) DefaultOutboundActions(ctx context.Context) (FirewallProfileActions, error) {
	var actions FirewallProfileActions
	if ctx != nil && ctx.Err() != nil {
		return actions, ctx.Err()
	}
	err := fwRunInCOM(func() error {
		policy, openErr := fwOpenPolicy2()
		if openErr != nil {
			return openErr
		}
		defer policy.release()
		domain, domainErr := policy.defaultOutboundAction(1)
		if domainErr != nil {
			return domainErr
		}
		private, privateErr := policy.defaultOutboundAction(2)
		if privateErr != nil {
			return privateErr
		}
		public, publicErr := policy.defaultOutboundAction(4)
		if publicErr != nil {
			return publicErr
		}
		actions = FirewallProfileActions{Domain: domain, Private: private, Public: public}
		return nil
	})
	return actions, err
}

// firewallProfileNames maps the NET_FW_PROFILE2_* bit values to their canonical
// Windows Firewall profile names.
var firewallProfileNames = []struct {
	Name    string
	Profile int32
}{
	{"Domain", 1},
	{"Private", 2},
	{"Public", 4},
}

// Profiles reads enabled state and default actions of all three firewall
// profiles without mutating anything.
func (e *FirewallEngine) Profiles(ctx context.Context) ([]FirewallProfileSnapshot, error) {
	var snapshots []FirewallProfileSnapshot
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	err := fwRunInCOM(func() error {
		policy, openErr := fwOpenPolicy2()
		if openErr != nil {
			return openErr
		}
		defer policy.release()
		snapshots = make([]FirewallProfileSnapshot, 0, len(firewallProfileNames))
		for _, entry := range firewallProfileNames {
			enabled, enabledErr := policy.firewallEnabled(entry.Profile)
			if enabledErr != nil {
				return enabledErr
			}
			inbound, inboundErr := policy.defaultInboundAction(entry.Profile)
			if inboundErr != nil {
				return inboundErr
			}
			outbound, outboundErr := policy.defaultOutboundAction(entry.Profile)
			if outboundErr != nil {
				return outboundErr
			}
			snapshots = append(snapshots, FirewallProfileSnapshot{
				Name:            entry.Name,
				Enabled:         enabled,
				DefaultInbound:  inbound,
				DefaultOutbound: outbound,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return snapshots, nil
}

const threatIntelRuleGroupPrefix = "VGT GeDefense Threat Intelligence "

// ThreatIntelRulesActive reports whether Windows Firewall currently holds an
// enabled inbound+outbound block rule pair for generation and no leftover rules
// from any other TI generation. It performs no mutations.
func (e *FirewallEngine) ThreatIntelRulesActive(ctx context.Context, generation string) (int, bool, error) {
	if ctx != nil && ctx.Err() != nil {
		return 0, false, ctx.Err()
	}
	generation = strings.ToLower(strings.TrimSpace(generation))
	if len(generation) != 64 {
		return 0, false, errors.New("winapi firewall: invalid threat intelligence generation")
	}
	for _, ch := range generation {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return 0, false, errors.New("winapi firewall: invalid threat intelligence generation")
		}
	}
	targetPrefix := strings.ToLower(threatIntelRuleGroupPrefix + generation[:16] + " ")
	var count int
	var clean bool
	err := fwRunInCOM(func() error {
		policy, openErr := fwOpenPolicy2()
		if openErr != nil {
			return openErr
		}
		defer policy.release()
		rules, rulesErr := policy.rules()
		if rulesErr != nil {
			return rulesErr
		}
		defer rules.release()
		records, enumErr := fwEnumerateGroupPrefixRules(ctx, rules, threatIntelRuleGroupPrefix)
		if enumErr != nil {
			return enumErr
		}
		inbound := 0
		outbound := 0
		for _, record := range records {
			groupLower := strings.ToLower(strings.TrimSpace(record.Group))
			if !strings.HasPrefix(groupLower, targetPrefix) {
				return nil
			}
			if !record.Enabled || record.Action != fwActionBlock || record.Protocol != fwProtocolAny {
				return nil
			}
			switch record.Direction {
			case fwDirectionIn:
				inbound++
			case fwDirectionOut:
				outbound++
			default:
				return nil
			}
		}
		count = len(records)
		clean = inbound > 0 && outbound > 0 && inbound == outbound
		return nil
	})
	return count, clean, err
}
