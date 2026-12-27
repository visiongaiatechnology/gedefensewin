// STATUS: DIAMANT VGT SUPREME
//go:build windows

package mhx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

// Native MHX mode/app-control read-back. It replaces the periodic
// `Set-VgtMhxProtection.ps1 -Mode X` / `Set-VgtMhxAppControl.ps1 -Action Status`
// invocations with bounded native reads. The signed write transactions remain
// the correction path and run only when this read-back proves drift.

const (
	mhxPolicyBaselineFile     = "windows-policy-baseline.json"
	mhxAppControlDirectory    = "appcontrol"
	mhxAppControlStateFile    = "active-policy.json"
	mhxPolicyStateMaxBytes    = 1 << 20
	mhxSovereignFirewallGroup = "VGT GeDefense Sovereign"

	// NET_FW_ACTION_BLOCK / NET_FW_ACTION_ALLOW from netfw.h.
	firewallActionBlock int32 = 0
	firewallActionAllow int32 = 1
)

var (
	// audit subcategory {0CCE922B-69AE-11D9-BED3-505054503030}: Process Creation.
	nativeAuditProcessCreationGUID = syscall.GUID{
		Data1: 0x0CCE922B, Data2: 0x69AE, Data3: 0x11D9,
		Data4: [8]byte{0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30},
	}
	// audit subcategory {0CCE9226-69AE-11D9-BED3-505054503030}: Filtering Platform Packet Drop.
	nativeAuditWFPFilterDropGUID = syscall.GUID{
		Data1: 0x0CCE9226, Data2: 0x69AE, Data3: 0x11D9,
		Data4: [8]byte{0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30},
	}
	// baselineASRGUID matches the GUID spelling the signed PowerShell baseline
	// writer persists and validates.
	baselineASRGUID = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
)

// mhxBaselineDocument is the persisted operator network/ASR baseline written by
// the signed protection transaction.
type mhxBaselineDocument struct {
	Format           *int `json:"Format"`
	FirewallProfiles []struct {
		Name                  string `json:"Name"`
		DefaultOutboundAction string `json:"DefaultOutboundAction"`
	} `json:"FirewallProfiles"`
	AsrIDs     []string `json:"AsrIds"`
	AsrActions []int    `json:"AsrActions"`
	Integrity  *struct {
		Algorithm      string `json:"Algorithm"`
		BaselineSHA256 string `json:"BaselineSha256"`
	} `json:"Integrity"`
}

func (e *Engine) readNativeBaseline(ctx context.Context) (mhxBaselineDocument, error) {
	var document mhxBaselineDocument
	if e == nil {
		return document, errors.New("MHX engine unavailable")
	}
	if ctx != nil && ctx.Err() != nil {
		return document, ctx.Err()
	}
	root := filepath.Clean(e.root)
	if err := winapi.ValidateReparseFreeLocalPath(root); err != nil {
		return document, fmt.Errorf("MHX baseline root rejected: %w", err)
	}
	path := filepath.Join(root, mhxPolicyBaselineFile)
	info, statErr := os.Lstat(path)
	if statErr != nil {
		return document, fmt.Errorf("MHX baseline unavailable: %w", statErr)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return document, errors.New("MHX baseline boundary validation failed")
	}
	if info.Size() <= 0 || info.Size() > mhxPolicyStateMaxBytes {
		return document, errors.New("MHX baseline size rejected")
	}
	raw, readErr := os.ReadFile(path)
	if readErr != nil {
		return document, readErr
	}
	if len(raw) == 0 || len(raw) > mhxPolicyStateMaxBytes || strings.IndexByte(string(raw), 0) >= 0 {
		return document, errors.New("MHX baseline content rejected")
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	if unmarshalErr := json.Unmarshal(raw, &document); unmarshalErr != nil {
		return document, errors.New("MHX baseline decoding failed")
	}
	if document.Format != nil && *document.Format != 2 {
		return document, errors.New("MHX baseline format rejected")
	}
	if len(document.FirewallProfiles) < 1 || len(document.FirewallProfiles) > 3 {
		return document, errors.New("MHX baseline firewall profile count rejected")
	}
	seen := make(map[string]struct{}, len(document.FirewallProfiles))
	for _, profile := range document.FirewallProfiles {
		switch profile.Name {
		case "Domain", "Private", "Public":
		default:
			return document, errors.New("MHX baseline firewall profile name rejected")
		}
		key := strings.ToLower(profile.Name)
		if _, duplicate := seen[key]; duplicate {
			return document, errors.New("MHX baseline firewall profile duplicated")
		}
		seen[key] = struct{}{}
		switch profile.DefaultOutboundAction {
		case "Allow", "Block", "NotConfigured":
		default:
			return document, errors.New("MHX baseline firewall action rejected")
		}
	}
	if len(document.AsrIDs) != len(document.AsrActions) || len(document.AsrIDs) > 256 {
		return document, errors.New("MHX baseline ASR table rejected")
	}
	for _, id := range document.AsrIDs {
		if !baselineASRGUID.MatchString(strings.TrimSpace(id)) {
			return document, errors.New("MHX baseline ASR rule id rejected")
		}
	}
	if document.Integrity != nil {
		if document.Integrity.Algorithm != "SHA256" || len(document.Integrity.BaselineSHA256) != 64 {
			return document, errors.New("MHX baseline integrity metadata rejected")
		}
		stored, decodeErr := hex.DecodeString(strings.ToLower(strings.TrimSpace(document.Integrity.BaselineSHA256)))
		if decodeErr != nil {
			return document, errors.New("MHX baseline integrity metadata rejected")
		}
		digest := sha256.Sum256(document.integrityMaterial())
		if !bytes.Equal(digest[:], stored) {
			return document, errors.New("MHX baseline integrity hash mismatch")
		}
	}
	return document, nil
}

// integrityMaterial reproduces the exact byte material the signed PowerShell
// writer hashes with `ConvertTo-Json -Depth 5 -Compress` over
// `[ordered]@{Format;FirewallProfiles;AsrIds;AsrActions}`. Every value in this
// structure is validated against a fixed vocabulary (profile names/actions, GUID
// spelling, integers) before this runs, so the escaping rules stay unambiguous.
func (d mhxBaselineDocument) integrityMaterial() []byte {
	var buffer bytes.Buffer
	format := 0
	if d.Format != nil {
		format = *d.Format
	}
	buffer.WriteString(`{"Format":`)
	buffer.WriteString(strconv.Itoa(format))
	buffer.WriteString(`,"FirewallProfiles":[`)
	for index, profile := range d.FirewallProfiles {
		if index > 0 {
			buffer.WriteByte(',')
		}
		buffer.WriteString(`{"Name":`)
		writePowerShellJSONString(&buffer, profile.Name)
		buffer.WriteString(`,"DefaultOutboundAction":`)
		writePowerShellJSONString(&buffer, profile.DefaultOutboundAction)
		buffer.WriteByte('}')
	}
	buffer.WriteString(`],"AsrIds":[`)
	for index, id := range d.AsrIDs {
		if index > 0 {
			buffer.WriteByte(',')
		}
		writePowerShellJSONString(&buffer, id)
	}
	buffer.WriteString(`],"AsrActions":[`)
	for index, action := range d.AsrActions {
		if index > 0 {
			buffer.WriteByte(',')
		}
		buffer.WriteString(strconv.Itoa(action))
	}
	buffer.WriteString(`]}`)
	return buffer.Bytes()
}

func writePowerShellJSONString(buffer *bytes.Buffer, value string) {
	buffer.WriteByte('"')
	for _, character := range value {
		switch character {
		case '"':
			buffer.WriteString(`\"`)
		case '\\':
			buffer.WriteString(`\\`)
		case '\b':
			buffer.WriteString(`\b`)
		case '\f':
			buffer.WriteString(`\f`)
		case '\n':
			buffer.WriteString(`\n`)
		case '\r':
			buffer.WriteString(`\r`)
		case '\t':
			buffer.WriteString(`\t`)
		default:
			if character < 0x20 {
				fmt.Fprintf(buffer, `\u%04x`, character)
				continue
			}
			buffer.WriteRune(character)
		}
	}
	buffer.WriteByte('"')
}

func baselineActionValue(action string) (int32, error) {
	switch action {
	case "Allow":
		return firewallActionAllow, nil
	case "Block":
		return firewallActionBlock, nil
	default:
		return 0, fmt.Errorf("MHX baseline action %q cannot be verified natively", action)
	}
}

func nativeFirewallProfiles(ctx context.Context) (map[string]winapi.FirewallProfileSnapshot, error) {
	engine := mhxFirewallSingleton()
	profiles, err := engine.Profiles(ctx)
	if err != nil {
		return nil, err
	}
	result := make(map[string]winapi.FirewallProfileSnapshot, len(profiles))
	for _, profile := range profiles {
		result[strings.ToLower(profile.Name)] = profile
	}
	return result, nil
}

func nativeDefenderRealtimeEnabled(ctx context.Context) error {
	for _, probe := range []struct {
		SubKey string
		Value  string
	}{
		{`SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`, "DisableRealtimeMonitoring"},
		{`SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`, "DisableRealtimeMonitoring"},
	} {
		value, err := winapi.ReadRegistryDWORD(ctx, syscall.HKEY_LOCAL_MACHINE, probe.SubKey, probe.Value)
		if err != nil {
			if winapi.IsRegistryValueMissing(err) {
				continue
			}
			return fmt.Errorf("Defender realtime probe unavailable: %w", err)
		}
		if value == 1 {
			return errors.New("Defender realtime protection is disabled")
		}
	}
	disabled, err := winapi.ReadRegistryDWORD(ctx, syscall.HKEY_LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Windows Defender`, "DisableAntiSpyware")
	if err != nil && !winapi.IsRegistryValueMissing(err) {
		return fmt.Errorf("Defender anti-spyware probe unavailable: %w", err)
	}
	if err == nil && disabled == 1 {
		return errors.New("Defender anti-spyware is disabled by policy")
	}
	service, serviceErr := winapi.QueryService(ctx, "WinDefend")
	if serviceErr != nil {
		return fmt.Errorf("Defender service probe unavailable: %w", serviceErr)
	}
	if !service.Present || !service.Running() || service.Disabled() {
		return errors.New("Defender service is not running")
	}
	return nil
}

func nativeProcessTelemetryEnabled(ctx context.Context) error {
	enabled, err := winapi.ReadRegistryDWORD(ctx, syscall.HKEY_LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`, "ProcessCreationIncludeCmdLine_Enabled")
	if err != nil && !winapi.IsRegistryValueMissing(err) {
		return fmt.Errorf("process telemetry registry probe unavailable: %w", err)
	}
	if err != nil || enabled != 1 {
		return errors.New("process creation command line telemetry is not enabled")
	}
	audited, auditErr := winapi.AuditSubcategoryEnabled(nativeAuditProcessCreationGUID, true, false)
	if auditErr != nil {
		return fmt.Errorf("process creation audit policy unavailable: %w", auditErr)
	}
	if !audited {
		return errors.New("process creation success auditing is not enabled")
	}
	return nil
}

func nativeWFPBlockTelemetryEnabled() error {
	audited, err := winapi.AuditSubcategoryEnabled(nativeAuditWFPFilterDropGUID, false, true)
	if err != nil {
		return fmt.Errorf("WFP audit policy unavailable: %w", err)
	}
	if !audited {
		return errors.New("WFP packet drop failure auditing is not enabled")
	}
	return nil
}

func nativeSovereignAllowRules(ctx context.Context) (int, error) {
	engine := mhxFirewallSingleton()
	rules, err := engine.ProgramRules(ctx, mhxSovereignFirewallGroup)
	if err != nil {
		return 0, err
	}
	return len(rules), nil
}

// verifyNativeProtectionState proves the complete MHX protection state natively.
// It returns nil only when the persisted signed-verification receipt is valid for
// mode and every natively observable OS effect still matches the desired state.
func (e *Engine) verifyNativeProtectionState(ctx context.Context, mode string) error {
	if e == nil {
		return errors.New("MHX engine unavailable")
	}
	if mode != "monitor" && mode != "guarded" && mode != "sovereign" {
		return errors.New("MHX mode rejected")
	}
	if e.Mode() != mode {
		return errors.New("MHX persisted mode does not match the requested mode")
	}
	if !e.protectionReceiptValid(mode) {
		return errors.New("signed protection verification receipt is missing or invalidated")
	}
	if err := nativeDefenderRealtimeEnabled(ctx); err != nil {
		return err
	}
	profiles, profileErr := nativeFirewallProfiles(ctx)
	if profileErr != nil {
		return fmt.Errorf("firewall profile read-back unavailable: %w", profileErr)
	}
	if mode == "sovereign" {
		for _, name := range []string{"domain", "private", "public"} {
			profile, present := profiles[name]
			if !present {
				return fmt.Errorf("firewall profile %q unavailable", name)
			}
			if !profile.Enabled || profile.DefaultOutbound != firewallActionBlock || profile.DefaultInbound != firewallActionBlock {
				return fmt.Errorf("firewall profile %q does not enforce the sovereign default deny", name)
			}
		}
		allowRules, allowErr := nativeSovereignAllowRules(ctx)
		if allowErr != nil {
			return fmt.Errorf("sovereign firewall rule read-back unavailable: %w", allowErr)
		}
		if allowRules < 1 {
			return errors.New("sovereign firewall allow rule group is empty")
		}
	} else {
		baseline, baselineErr := e.readNativeBaseline(ctx)
		if baselineErr != nil {
			return baselineErr
		}
		for _, expected := range baseline.FirewallProfiles {
			profile, present := profiles[strings.ToLower(expected.Name)]
			if !present {
				return fmt.Errorf("firewall profile %q unavailable", expected.Name)
			}
			expectedValue, actionErr := baselineActionValue(expected.DefaultOutboundAction)
			if actionErr != nil {
				return actionErr
			}
			if profile.DefaultOutbound != expectedValue {
				return fmt.Errorf("firewall profile %q outbound action drifted", expected.Name)
			}
		}
		allowRules, allowErr := nativeSovereignAllowRules(ctx)
		if allowErr != nil {
			return fmt.Errorf("sovereign firewall rule read-back unavailable: %w", allowErr)
		}
		if allowRules != 0 {
			return errors.New("sovereign firewall allow rules remain outside sovereign mode")
		}
	}
	if err := nativeProcessTelemetryEnabled(ctx); err != nil {
		return err
	}
	if err := nativeWFPBlockTelemetryEnabled(); err != nil {
		return err
	}
	appControl, appControlErr := e.nativeAppControlStatus(ctx)
	if appControlErr != nil {
		return fmt.Errorf("app control read-back unavailable: %w", appControlErr)
	}
	if mode == "sovereign" {
		if !appControl.Enforced || !appControl.KernelEnforcement {
			return errors.New("app control is not enforced in sovereign mode")
		}
	} else if appControl.Enforced || appControl.KernelEnforcement {
		return errors.New("app control enforcement is active outside sovereign mode")
	}
	return nil
}

// nativeAppControlStatus is the exact native equivalent of the signed script's
// `-Action Status`: it reads the persisted policy transaction state.
func (e *Engine) nativeAppControlStatus(ctx context.Context) (AppControlResult, error) {
	result := AppControlResult{TimestampUTC: time.Now().UTC().Format(time.RFC3339Nano), State: "ABSENT"}
	if e == nil {
		return result, errors.New("MHX engine unavailable")
	}
	if ctx != nil && ctx.Err() != nil {
		return result, ctx.Err()
	}
	root := filepath.Join(filepath.Clean(e.root), mhxAppControlDirectory)
	if err := winapi.ValidateReparseFreeLocalPath(root); err != nil {
		// A missing directory is an absent policy, not a read failure.
		if errors.Is(err, os.ErrNotExist) {
			return result, nil
		}
		return result, fmt.Errorf("app control state root rejected: %w", err)
	}
	path := filepath.Join(root, mhxAppControlStateFile)
	info, statErr := os.Lstat(path)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return result, nil
		}
		return result, statErr
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return result, errors.New("app control state boundary validation failed")
	}
	if info.Size() <= 0 || info.Size() > mhxPolicyStateMaxBytes {
		e.quarantineAppControlState(path)
		return result, nil
	}
	raw, readErr := os.ReadFile(path)
	if readErr != nil {
		return result, readErr
	}
	if len(raw) == 0 || strings.IndexByte(string(raw), 0) >= 0 {
		e.quarantineAppControlState(path)
		return result, nil
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	var document struct {
		PolicyID            *string `json:"policyId"`
		Enforced            *bool   `json:"enforced"`
		AllowedApplications *int    `json:"allowedApplications"`
	}
	if unmarshalErr := json.Unmarshal(raw, &document); unmarshalErr != nil {
		e.quarantineAppControlState(path)
		return result, nil
	}
	if document.PolicyID == nil || document.Enforced == nil || document.AllowedApplications == nil {
		e.quarantineAppControlState(path)
		return result, nil
	}
	policyID := strings.TrimSpace(*document.PolicyID)
	if len(policyID) > 128 || strings.ContainsAny(policyID, "\x00\r\n") {
		return result, errors.New("app control policy id rejected")
	}
	if *document.AllowedApplications < 0 || *document.AllowedApplications > 10000 {
		return result, errors.New("app control allowed application count rejected")
	}
	if policyID == "" {
		return result, nil
	}
	result.State = "DEPLOYED"
	result.PolicyID = policyID
	result.Enforced = *document.Enforced
	result.KernelEnforcement = *document.Enforced
	return result, nil
}

func (e *Engine) quarantineAppControlState(path string) {
	if e == nil || path == "" {
		return
	}
	backup := fmt.Sprintf("%s.corrupt-%s-%d", path, time.Now().UTC().Format("20060102150405"), os.Getpid())
	if renameErr := os.Rename(path, backup); renameErr != nil {
		_ = os.Remove(path)
	}
}

func verifyNativeThreatIntelFirewall(ctx context.Context, generation string) (int, bool) {
	rules, clean, err := winapi.NewFirewallEngine().ThreatIntelRulesActive(ctx, generation)
	if err != nil {
		return 0, false
	}
	return rules, clean
}
