// STATUS: PLATIN VGT SUPREME
//go:build windows

package firewall

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unsafe"
)

// fwRuleRecord is one rule from the Windows Firewall store reduced to the
// properties the MHX allow-list reconciliation compares.
type fwRuleRecord struct {
	Name      string
	Program   string
	Group     string
	Direction int32
	Action    int32
	Protocol  int32
	Enabled   bool
}

func (r *fwRule) getBSTRProperty(method uintptr, operation string) (string, error) {
	var bstr unsafe.Pointer
	hr := fwCall(method, uintptr(unsafe.Pointer(r)), uintptr(unsafe.Pointer(&bstr)))
	if err := fwCheckHResult(operation, hr); err != nil {
		return "", err
	}
	value := fwReadBSTR(bstr)
	fwFreeBSTR(bstr)
	return value, nil
}

func (r *fwRule) getName() (string, error) {
	return r.getBSTRProperty(r.vtbl.getName, "INetFwRule::get_Name")
}

func (r *fwRule) getApplicationName() (string, error) {
	return r.getBSTRProperty(r.vtbl.getApplicationName, "INetFwRule::get_ApplicationName")
}

func (r *fwRule) getGrouping() (string, error) {
	return r.getBSTRProperty(r.vtbl.getGrouping, "INetFwRule::get_Grouping")
}

func (r *fwRule) getInt32Property(method uintptr, operation string) (int32, error) {
	var value int32
	hr := fwCall(method, uintptr(unsafe.Pointer(r)), uintptr(unsafe.Pointer(&value)))
	if err := fwCheckHResult(operation, hr); err != nil {
		return -1, err
	}
	return value, nil
}

func (r *fwRule) getDirection() (int32, error) {
	return r.getInt32Property(r.vtbl.getDirection, "INetFwRule::get_Direction")
}

func (r *fwRule) getAction() (int32, error) {
	return r.getInt32Property(r.vtbl.getAction, "INetFwRule::get_Action")
}

func (r *fwRule) getProtocol() (int32, error) {
	return r.getInt32Property(r.vtbl.getProtocol, "INetFwRule::get_Protocol")
}

func (r *fwRule) getEnabled() (bool, error) {
	var enabled int16
	hr := fwCall(r.vtbl.getEnabled, uintptr(unsafe.Pointer(r)), uintptr(unsafe.Pointer(&enabled)))
	if err := fwCheckHResult("INetFwRule::get_Enabled", hr); err != nil {
		return false, err
	}
	return enabled != 0, nil
}

func (r *fwRule) putBSTRProperty(method uintptr, value, operation string) error {
	bstr, err := fwNewBSTR(value)
	if err != nil {
		return err
	}
	defer fwFreeBSTR(bstr)
	hr := fwCall(method, uintptr(unsafe.Pointer(r)), uintptr(bstr))
	return fwCheckHResult(operation, hr)
}

func (r *fwRule) putName(value string) error {
	return r.putBSTRProperty(r.vtbl.putName, value, "INetFwRule::put_Name")
}

func (r *fwRule) putApplicationName(value string) error {
	return r.putBSTRProperty(r.vtbl.putApplicationName, value, "INetFwRule::put_ApplicationName")
}

func (r *fwRule) putGrouping(value string) error {
	return r.putBSTRProperty(r.vtbl.putGrouping, value, "INetFwRule::put_Grouping")
}

func (r *fwRule) putDescription(value string) error {
	return r.putBSTRProperty(r.vtbl.putDescription, value, "INetFwRule::put_Description")
}

func (r *fwRule) putInt32Property(method uintptr, value int32, operation string) error {
	hr := fwCall(method, uintptr(unsafe.Pointer(r)), uintptr(value))
	return fwCheckHResult(operation, hr)
}

func (r *fwRule) putDirection(value int32) error {
	return r.putInt32Property(r.vtbl.putDirection, value, "INetFwRule::put_Direction")
}

func (r *fwRule) putAction(value int32) error {
	return r.putInt32Property(r.vtbl.putAction, value, "INetFwRule::put_Action")
}

func (r *fwRule) putProtocol(value int32) error {
	return r.putInt32Property(r.vtbl.putProtocol, value, "INetFwRule::put_Protocol")
}

func (r *fwRule) putProfiles(value int32) error {
	return r.putInt32Property(r.vtbl.putProfiles, value, "INetFwRule::put_Profiles")
}

func (r *fwRule) putEnabled(value bool) error {
	flag := uintptr(0)
	if value {
		flag = 0xFFFF // VARIANT_TRUE (-1) as 16-bit VARIANT_BOOL
	}
	hr := fwCall(r.vtbl.putEnabled, uintptr(unsafe.Pointer(r)), flag)
	return fwCheckHResult("INetFwRule::put_Enabled", hr)
}

// matchesGroup reads the group first so unrelated firewall rules are not fully
// inspected during the periodic reconciliation.
func (r *fwRule) matchesGroup(group string) (bool, error) {
	value, err := r.getGrouping()
	if err != nil {
		return false, err
	}
	return strings.EqualFold(strings.TrimSpace(value), group), nil
}

func (r *fwRule) record() (fwRuleRecord, error) {
	name, nameErr := r.getName()
	if nameErr != nil {
		return fwRuleRecord{}, nameErr
	}
	program, programErr := r.getApplicationName()
	if programErr != nil {
		return fwRuleRecord{}, programErr
	}
	group, groupErr := r.getGrouping()
	if groupErr != nil {
		return fwRuleRecord{}, groupErr
	}
	direction, directionErr := r.getDirection()
	if directionErr != nil {
		return fwRuleRecord{}, directionErr
	}
	action, actionErr := r.getAction()
	if actionErr != nil {
		return fwRuleRecord{}, actionErr
	}
	protocol, protocolErr := r.getProtocol()
	if protocolErr != nil {
		return fwRuleRecord{}, protocolErr
	}
	enabled, enabledErr := r.getEnabled()
	if enabledErr != nil {
		return fwRuleRecord{}, enabledErr
	}
	return fwRuleRecord{
		Name:      strings.TrimSpace(name),
		Program:   strings.TrimSpace(program),
		Group:     strings.TrimSpace(group),
		Direction: direction,
		Action:    action,
		Protocol:  protocol,
		Enabled:   enabled,
	}, nil
}

// fwEnumerateGroupRules walks the firewall rule collection through the native
// IEnumVARIANT contract and returns only rules of the requested group. The walk
// is bounded and honours context cancellation.
func fwEnumerateGroupRules(ctx context.Context, rules *fwRules, group string) ([]fwRuleRecord, error) {
	if rules == nil {
		return nil, errors.New("winapi firewall: rule collection unavailable")
	}
	var unknown unsafe.Pointer
	hr := fwCall(rules.vtbl.newEnum, uintptr(unsafe.Pointer(rules)), uintptr(unsafe.Pointer(&unknown)))
	if err := fwCheckHResult("INetFwRules::get__NewEnum", hr); err != nil {
		return nil, err
	}
	if unknown == nil {
		return nil, errors.New("winapi firewall: rule enumerator unavailable")
	}
	defer fwReleaseUnknown(unknown)

	enumeratorPointer, err := fwQueryInterface(unknown, &fwIIDEnumVARIANT)
	if err != nil {
		return nil, err
	}
	enumerator := (*fwEnumVariant)(enumeratorPointer)
	defer enumerator.release()

	records := make([]fwRuleRecord, 0, 64)
	for index := 0; index < fwMaxFirewallRules; index++ {
		if ctx != nil && index%64 == 0 {
			if contextErr := ctx.Err(); contextErr != nil {
				return nil, contextErr
			}
		}
		var variant fwVariant
		var fetched uint32
		nextResult := fwCall(
			enumerator.vtbl.next,
			uintptr(unsafe.Pointer(enumerator)),
			1,
			uintptr(unsafe.Pointer(&variant)),
			uintptr(unsafe.Pointer(&fetched)),
		)
		if fwHResultValue(nextResult) == fwHResultSFalse {
			// S_FALSE is the documented end of enumeration (fewer elements than
			// requested), not a failure.
			fwClearVariant(&variant)
			return records, nil
		}
		if err := fwCheckHResult("IEnumVARIANT::Next", nextResult); err != nil {
			fwClearVariant(&variant)
			return nil, err
		}
		if fetched == 0 {
			fwClearVariant(&variant)
			return records, nil
		}
		dispatch := variant.dispatchPointer()
		if dispatch == nil {
			fwClearVariant(&variant)
			continue
		}
		rulePointer, queryErr := fwQueryInterface(dispatch, &fwIIDNetFwRule)
		fwClearVariant(&variant)
		if queryErr != nil {
			// A rule from the enumerator that cannot expose INetFwRule cannot be
			// attributed to a group, so the owned group can no longer be proven
			// converged. Fail closed instead of silently skipping it.
			return nil, fmt.Errorf("winapi firewall: rule %d: %w", index, queryErr)
		}
		rule := (*fwRule)(rulePointer)
		inGroup, groupErr := rule.matchesGroup(group)
		if groupErr != nil {
			fwReleaseUnknown(rulePointer)
			return nil, fmt.Errorf("winapi firewall: rule %d group read-back: %w", index, groupErr)
		}
		if inGroup {
			record, recordErr := rule.record()
			fwReleaseUnknown(rulePointer)
			if recordErr != nil {
				return nil, recordErr
			}
			records = append(records, record)
			continue
		}
		fwReleaseUnknown(rulePointer)
	}
	return nil, fmt.Errorf("winapi firewall: rule enumeration exceeded %d rules", fwMaxFirewallRules)
}

// fwAddProgramAllowRule creates one outbound program allow rule and adds it to
// the firewall store. The created properties are verified before the object is
// handed to the rule collection.
func fwAddProgramAllowRule(rules *fwRules, spec FirewallProgramRule) error {
	if rules == nil {
		return errors.New("winapi firewall: rule collection unavailable")
	}
	var pointer unsafe.Pointer
	if err := fwCreateComInstance(&fwCLSIDNetFwRule, &fwIIDNetFwRule, &pointer); err != nil {
		return err
	}
	rule := (*fwRule)(pointer)
	defer rule.release()
	if err := rule.putName(spec.Name); err != nil {
		return err
	}
	if err := rule.putDescription(spec.Description); err != nil {
		return err
	}
	if err := rule.putApplicationName(spec.Program); err != nil {
		return err
	}
	if err := rule.putGrouping(spec.Group); err != nil {
		return err
	}
	if err := rule.putDirection(fwDirectionOut); err != nil {
		return err
	}
	if err := rule.putAction(fwActionAllow); err != nil {
		return err
	}
	if err := rule.putProtocol(fwProtocolAny); err != nil {
		return err
	}
	if err := rule.putProfiles(fwProfileAll); err != nil {
		return err
	}
	if err := rule.putEnabled(true); err != nil {
		return err
	}
	if err := rule.verifySpec(spec); err != nil {
		return err
	}
	hr := fwCall(rules.vtbl.add, uintptr(unsafe.Pointer(rules)), uintptr(pointer))
	return fwCheckHResult("INetFwRules::Add", hr)
}

func (r *fwRule) verifySpec(spec FirewallProgramRule) error {
	name, err := r.getName()
	if err != nil {
		return err
	}
	program, err := r.getApplicationName()
	if err != nil {
		return err
	}
	group, err := r.getGrouping()
	if err != nil {
		return err
	}
	direction, err := r.getDirection()
	if err != nil {
		return err
	}
	action, err := r.getAction()
	if err != nil {
		return err
	}
	protocol, err := r.getProtocol()
	if err != nil {
		return err
	}
	enabled, err := r.getEnabled()
	if err != nil {
		return err
	}
	if !strings.EqualFold(name, spec.Name) ||
		!strings.EqualFold(strings.TrimSpace(program), spec.Program) ||
		!strings.EqualFold(strings.TrimSpace(group), spec.Group) ||
		direction != fwDirectionOut ||
		action != fwActionAllow ||
		protocol != fwProtocolAny ||
		!enabled {
		return errors.New("winapi firewall: created rule does not match its specification")
	}
	return nil
}

// fwEnumerateGroupPrefixRules walks the firewall rule collection via IEnumVARIANT
// and returns every rule whose Grouping starts with groupPrefix (case-insensitive).
func fwEnumerateGroupPrefixRules(ctx context.Context, rules *fwRules, groupPrefix string) ([]fwRuleRecord, error) {
	if rules == nil {
		return nil, errors.New("winapi firewall: rule collection unavailable")
	}
	var unknown unsafe.Pointer
	hr := fwCall(rules.vtbl.newEnum, uintptr(unsafe.Pointer(rules)), uintptr(unsafe.Pointer(&unknown)))
	if err := fwCheckHResult("INetFwRules::get__NewEnum", hr); err != nil {
		return nil, err
	}
	if unknown == nil {
		return nil, errors.New("winapi firewall: rule enumerator unavailable")
	}
	defer fwReleaseUnknown(unknown)

	enumeratorPointer, err := fwQueryInterface(unknown, &fwIIDEnumVARIANT)
	if err != nil {
		return nil, err
	}
	enumerator := (*fwEnumVariant)(enumeratorPointer)
	defer enumerator.release()

	prefixLower := strings.ToLower(strings.TrimSpace(groupPrefix))
	records := make([]fwRuleRecord, 0, 16)
	for index := 0; index < fwMaxFirewallRules; index++ {
		if ctx != nil && index%64 == 0 {
			if contextErr := ctx.Err(); contextErr != nil {
				return nil, contextErr
			}
		}
		var variant fwVariant
		var fetched uint32
		nextResult := fwCall(
			enumerator.vtbl.next,
			uintptr(unsafe.Pointer(enumerator)),
			1,
			uintptr(unsafe.Pointer(&variant)),
			uintptr(unsafe.Pointer(&fetched)),
		)
		if fwHResultValue(nextResult) == fwHResultSFalse {
			fwClearVariant(&variant)
			return records, nil
		}
		if err := fwCheckHResult("IEnumVARIANT::Next", nextResult); err != nil {
			fwClearVariant(&variant)
			return nil, err
		}
		if fetched == 0 {
			fwClearVariant(&variant)
			return records, nil
		}
		dispatch := variant.dispatchPointer()
		if dispatch == nil {
			fwClearVariant(&variant)
			continue
		}
		rulePointer, queryErr := fwQueryInterface(dispatch, &fwIIDNetFwRule)
		fwClearVariant(&variant)
		if queryErr != nil {
			return nil, fmt.Errorf("winapi firewall: rule %d: %w", index, queryErr)
		}
		rule := (*fwRule)(rulePointer)
		group, groupErr := rule.getGrouping()
		if groupErr != nil {
			fwReleaseUnknown(rulePointer)
			return nil, fmt.Errorf("winapi firewall: rule %d group read-back: %w", index, groupErr)
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(group)), prefixLower) {
			record, recordErr := rule.record()
			fwReleaseUnknown(rulePointer)
			if recordErr != nil {
				return nil, recordErr
			}
			records = append(records, record)
			continue
		}
		fwReleaseUnknown(rulePointer)
	}
	return nil, fmt.Errorf("winapi firewall: rule enumeration exceeded %d rules", fwMaxFirewallRules)
}

func fwRemoveRuleByName(rules *fwRules, name string) error {
	if rules == nil {
		return errors.New("winapi firewall: rule collection unavailable")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("winapi firewall: refusing to remove an unnamed firewall rule")
	}
	bstr, err := fwNewBSTR(name)
	if err != nil {
		return err
	}
	defer fwFreeBSTR(bstr)
	hr := fwCall(rules.vtbl.remove, uintptr(unsafe.Pointer(rules)), uintptr(bstr))
	return fwCheckHResult("INetFwRules::Remove", hr)
}
