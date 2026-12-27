// STATUS: PLATIN VGT SUPREME
//go:build windows

package hardening

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

// Windows Defender registry locations consumed by the native audit. All reads
// are bounded and read-only.
const (
	defenderRootPath              = `SOFTWARE\Microsoft\Windows Defender`
	defenderPolicyPath            = `SOFTWARE\Policies\Microsoft\Windows Defender`
	defenderSpynetPath            = `SOFTWARE\Microsoft\Windows Defender\Spynet`
	defenderMpEnginePath          = `SOFTWARE\Microsoft\Windows Defender\MpEngine`
	defenderFeaturesPath          = `SOFTWARE\Microsoft\Windows Defender\Features`
	defenderSignatureUpdatesPath  = `SOFTWARE\Microsoft\Windows Defender\Signature Updates`
	defenderExploitGuardPath      = `SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard`
	defenderASRRulesPath          = defenderExploitGuardPath + `\ASR\Rules`
	defenderCFAPath               = defenderExploitGuardPath + `\Controlled Folder Access`
	defenderNetworkProtectionPath = defenderExploitGuardPath + `\Network Protection`
)

// The Defender management interface (MpClient.dll, documented MpManager* API)
// exposes one MPCOMPONENT_STATUS entry per MPCOMPONENT_ID. The array is part of
// MPSTATUS_INFO; its offset depends on the ThreatState array size of the
// installed engine. Layouts are *validated* before any value is trusted and a
// rejected layout degrades into UnverifiedFields instead of fabricated state.
const (
	mpClientStatusBufferBytes    = 16 << 10
	mpClientStatusCanary         = 0xa5
	mpClientMinStatusBytes       = 400
	mpClientFixedStatusBytes     = 432
	mpClientComponentCount       = 11
	mpClientComponentEntryBytes  = 8
	mpClientProductExpirationLen = 8
	mpClientProductStatusMask    = 0x00ffffff
	mpStatusHealthInitialized    = 1 << 19
	mpStatusServiceUnavailable   = 1 << 0
	mpStatusEngineUnavailable    = 1 << 1
	mpStatusDueAVSignature       = 1 << 5
)

const (
	mpComponentASSig = iota
	mpComponentAVSig
	mpComponentRealtime
	mpComponentOnAccess
	mpComponentIOAV
	mpComponentBehavior
	mpComponentAutoScan
	mpComponentAutoSignatureUpdate
	mpComponentIPC
	mpComponentNIS
	mpComponentELAM
)

// defenderManagementStatus is the validated, read-only component snapshot from
// MpManagerStatusQueryEx.
type defenderManagementStatus struct {
	valid            bool
	productStatus    uint32
	componentEnabled [mpClientComponentCount]bool
}

// defenderAuditData carries the measurement intermediate between the native
// registry/SCM reads and the JSON telemetry snapshot.
type defenderAuditData struct {
	management      defenderManagementStatus
	managementValid bool
	serviceMeasured bool
	policyDisabled  bool
	preferences     defenderPreferenceData
}

// auditDefender fills every Defender field that can be measured natively: SCM
// service state, the documented Defender management interface for component
// state and Windows Defender registry policy for preferences, signatures and
// attack-surface-reduction rules.
func (collector *auditCollector) auditDefender(ctx context.Context) {
	data := defenderAuditData{preferences: defenderPreferenceData{signatureAgeDays: -1}}
	service, serviceErr := winapi.QueryService(ctx, "WinDefend")
	if serviceErr != nil {
		collector.markUnverified("DefenderService")
		collector.markUnverified("Defender")
	} else {
		data.serviceMeasured = true
		collector.result.DefenderService = service.Running()
	}
	data.management, data.managementValid = readDefenderManagementStatus(collector)
	data.preferences = collector.readDefenderPreferences()
	data.policyDisabled = collector.defenderDisabledByPolicy()
	collector.applyDefenderComponents(&data)
	collector.applyDefenderPreferences(&data)
	collector.result.DefenderTelemetry = buildDefenderTelemetry(&collector.result, &data)
	// Native read-only auditing intentionally does not query exclusion lists or
	// the Defender threat history: both require APIs outside this scope. Their
	// telemetry sections stay nil and are declared as unverified.
	collector.markUnverified("DefenderTelemetry.Exclusions")
	collector.markUnverified("DefenderTelemetry.ThreatHistory")
}

// defenderDisabledByPolicy reports whether an administrator explicitly disabled
// Microsoft Defender Antivirus through policy. This is an intent signal that is
// combined with the measured service/engine state; it never overrides a running
// service into "enabled".
func (collector *auditCollector) defenderDisabledByPolicy() bool {
	key, ok := collector.openRegistry(defenderPolicyPath)
	if !ok {
		return false
	}
	defer collector.closeRegistry(key)
	value, err := key.ReadDWORD("DisableAntiSpyware")
	if err != nil {
		if !winapi.IsRegistryValueMissing(err) {
			collector.markUnverified("Defender.Policy")
		}
		return false
	}
	return value == 1
}

// applyDefenderComponents maps the validated management component state onto
// the flat Result fields and enforces the product's honesty contract when the
// management interface is unavailable.
func (collector *auditCollector) applyDefenderComponents(data *defenderAuditData) {
	if data.policyDisabled {
		collector.result.Defender = false
	}
	if !data.managementValid {
		for _, field := range []string{"RealTimeProtection", "BehaviorProtection", "IoavProtection", "Defender.NIS", "Defender.ComponentStatus"} {
			collector.markUnverified(field)
		}
		return
	}
	collector.result.RealTimeProtection = data.management.componentEnabled[mpComponentRealtime]
	collector.result.BehaviorProtection = data.management.componentEnabled[mpComponentBehavior]
	collector.result.IOAVProtection = data.management.componentEnabled[mpComponentIOAV]
	if !data.policyDisabled && data.serviceMeasured {
		engineAvailable := data.management.productStatus&(mpStatusServiceUnavailable|mpStatusEngineUnavailable) == 0
		collector.result.Defender = collector.result.DefenderService && engineAvailable
	}
}

// applyDefenderPreferences converts registry preference values into the flat
// Result fields. Missing policy values are "not configured" and verified as
// such; read failures are marked unverified.
func (collector *auditCollector) applyDefenderPreferences(data *defenderAuditData) {
	preferences := &data.preferences
	if preferences.mapsReporting != nil {
		collector.result.CloudProtection = *preferences.mapsReporting >= 1
	} else {
		collector.result.CloudProtection = false
		collector.markUnverified("CloudProtection")
	}
	if preferences.cloudBlockLevel != nil {
		collector.result.CloudBlockLevel = strconv.FormatUint(uint64(*preferences.cloudBlockLevel), 10)
	} else {
		collector.result.CloudBlockLevel = "Unavailable"
		collector.markUnverified("CloudBlockLevel")
	}
	if preferences.submitSamplesConsent != nil {
		collector.result.SampleSubmission = *preferences.submitSamplesConsent != 2
	} else {
		collector.markUnverified("SampleSubmission")
	}
	collector.result.NetworkProtection = preferences.networkProtection != nil && *preferences.networkProtection == 1
	collector.result.ControlledFolderAccess = preferences.controlledFolderAccess != nil && *preferences.controlledFolderAccess == 1
	if preferences.tamperProtection != nil {
		switch *preferences.tamperProtection {
		case 1, 5:
			collector.result.TamperProtection = true
		case 0, 4:
			collector.result.TamperProtection = false
		default:
			collector.markUnverified("TamperProtection")
		}
	} else {
		collector.markUnverified("TamperProtection")
	}
	if preferences.asrRulesAvailable {
		configured := 0
		blocking := 0
		for _, action := range preferences.asrActions {
			configured++
			if action == 1 {
				blocking++
			}
		}
		collector.result.ASRRules = configured
		collector.result.ASRBlockRules = blocking
		// Unsupported third-party ASR rule inventory would require registry
		// enumeration; it is intentionally reported as unverified.
		collector.markUnverified("ASR.UnsupportedRuleInventory")
	} else {
		collector.markUnverified("ASRRules")
		collector.markUnverified("ASRBlockRules")
	}
	if preferences.signatureAgeKnown {
		collector.result.SignatureAgeDays = preferences.signatureAgeDays
	} else {
		collector.result.SignatureAgeDays = -1
		collector.markUnverified("SignatureAgeDays")
	}
}

// readDefenderManagementStatus resolves, signature-verifies and queries
// MpClient.dll. The DLL path is derived from the Defender InstallLocation
// registry value and must stay inside the Defender platform directory; the
// Authenticode/catalog verification prevents loading a hijacked module.
func readDefenderManagementStatus(collector *auditCollector) (defenderManagementStatus, bool) {
	key, err := winapi.OpenRegistryKey(syscall.HKEY_LOCAL_MACHINE, defenderRootPath)
	if err != nil {
		return defenderManagementStatus{}, false
	}
	installLocation, readErr := key.ReadSZ("InstallLocation", 512)
	collector.closeRegistry(key)
	if readErr != nil {
		return defenderManagementStatus{}, false
	}
	dllPath, pathErr := defenderMpClientPath(installLocation)
	if pathErr != nil {
		return defenderManagementStatus{}, false
	}
	signature, signatureErr := winapi.VerifyCodeSignature(dllPath)
	if signatureErr != nil || !signature.Trusted {
		return defenderManagementStatus{}, false
	}
	status, queryErr := queryDefenderManagementStatus(dllPath)
	if queryErr != nil {
		return defenderManagementStatus{}, false
	}
	return status, status.valid
}

// defenderMpClientPath validates the engine-supplied platform directory before
// it is used as a DLL path. The path must be absolute, name MpClient.dll and
// live strictly inside one of the two canonical Microsoft Defender directories:
// %ProgramData%\Microsoft\Windows Defender\Platform (updated platform) or
// %ProgramFiles%\Windows Defender (inbox LTSC/Windows 11 installation).
func defenderMpClientPath(installLocation string) (string, error) {
	installLocation = strings.TrimSpace(installLocation)
	if installLocation == "" || len(installLocation) > 512 || strings.IndexByte(installLocation, 0) >= 0 {
		return "", errors.New("defender platform location rejected")
	}
	if !filepath.IsAbs(installLocation) {
		return "", errors.New("defender platform location is not absolute")
	}
	cleaned := filepath.Clean(installLocation)
	cleanedLower := strings.ToLower(cleaned)
	allowed := false
	if programData := strings.TrimSpace(os.Getenv("ProgramData")); programData != "" && filepath.IsAbs(programData) {
		platformRoot := strings.ToLower(filepath.Clean(filepath.Join(programData, "Microsoft", "Windows Defender", "Platform")))
		if strings.HasPrefix(cleanedLower+string(os.PathSeparator), platformRoot+string(os.PathSeparator)) {
			allowed = true
		}
	}
	if !allowed {
		if programFiles := strings.TrimSpace(os.Getenv("ProgramFiles")); programFiles != "" && filepath.IsAbs(programFiles) {
			inboxRoot := strings.ToLower(filepath.Clean(filepath.Join(programFiles, "Windows Defender")))
			if cleanedLower == inboxRoot {
				allowed = true
			}
		}
	}
	if !allowed {
		return "", fmt.Errorf("defender platform location %q is outside canonical Defender roots", cleaned)
	}
	dllPath := filepath.Join(cleaned, "MpClient.dll")
	if !strings.EqualFold(filepath.Base(dllPath), "MpClient.dll") {
		return "", errors.New("defender management module name rejected")
	}
	return dllPath, nil
}

func queryDefenderManagementStatus(dllPath string) (defenderManagementStatus, error) {
	dll := syscall.NewLazyDLL(dllPath)
	openProcedure := dll.NewProc("MpManagerOpen")
	queryProcedure := dll.NewProc("MpManagerStatusQueryEx")
	closeProcedure := dll.NewProc("MpHandleClose")
	for name, procedure := range map[string]*syscall.LazyProc{"MpManagerOpen": openProcedure, "MpManagerStatusQueryEx": queryProcedure, "MpHandleClose": closeProcedure} {
		if err := procedure.Find(); err != nil {
			return defenderManagementStatus{}, fmt.Errorf("%s unavailable: %w", name, err)
		}
	}
	var handle uintptr
	result, _, callErr := openProcedure.Call(0, uintptr(unsafe.Pointer(&handle)))
	if hresult := int32(uint32(result)); hresult < 0 || handle == 0 {
		return defenderManagementStatus{}, fmt.Errorf("MpManagerOpen failed (0x%08x): %v", uint32(result), callErr)
	}
	defer func() { _, _, _ = closeProcedure.Call(handle) }()
	buffer := make([]byte, mpClientStatusBufferBytes)
	for index := range buffer {
		buffer[index] = mpClientStatusCanary
	}
	result, _, callErr = queryProcedure.Call(handle, 0, uintptr(unsafe.Pointer(&buffer[0])))
	if hresult := int32(uint32(result)); hresult < 0 {
		return defenderManagementStatus{}, fmt.Errorf("MpManagerStatusQueryEx failed (0x%08x): %v", uint32(result), callErr)
	}
	return parseDefenderManagementStatus(buffer)
}

// parseDefenderManagementStatus validates candidate MPSTATUS_INFO layouts. The
// canary tail reveals how many bytes the engine actually wrote; a fixed-size
// fallback covers engines that leave the trailing expiration field untouched.
func parseDefenderManagementStatus(buffer []byte) (defenderManagementStatus, error) {
	written := lastWrittenStatusByte(buffer)
	candidates := []int{}
	if written >= mpClientMinStatusBytes && written <= len(buffer) {
		candidates = append(candidates, written)
	}
	candidates = append(candidates, mpClientFixedStatusBytes)
	seen := make(map[int]struct{}, len(candidates))
	for _, size := range candidates {
		if _, duplicate := seen[size]; duplicate {
			continue
		}
		seen[size] = struct{}{}
		status, valid := validateDefenderManagementStatus(buffer[:size])
		if valid {
			return status, nil
		}
	}
	return defenderManagementStatus{}, errors.New("MpClient status layout validation failed")
}

func lastWrittenStatusByte(buffer []byte) int {
	for index := len(buffer) - 1; index >= 0; index-- {
		if buffer[index] != mpClientStatusCanary {
			return index + 1
		}
	}
	return 0
}

func validateDefenderManagementStatus(buffer []byte) (defenderManagementStatus, bool) {
	status := defenderManagementStatus{}
	minimum := mpClientProductExpirationLen + 2 + 2*144 + 24 + mpClientComponentCount*mpClientComponentEntryBytes
	if len(buffer) < minimum {
		return status, false
	}
	productStatus := binary.LittleEndian.Uint32(buffer[0:4])
	if productStatus&^uint32(mpClientProductStatusMask) != 0 {
		return status, false
	}
	if productStatus&mpStatusHealthInitialized == 0 && productStatus&mpStatusServiceUnavailable == 0 {
		return status, false
	}
	if !defenderScanRecordPlausible(buffer, 8) || !defenderScanRecordPlausible(buffer, 8+144) {
		return status, false
	}
	componentOffset := len(buffer) - mpClientProductExpirationLen - mpClientComponentCount*mpClientComponentEntryBytes
	if componentOffset < 8+2*144+24 {
		return status, false
	}
	enabledCount := 0
	for index := 0; index < mpClientComponentCount; index++ {
		entryOffset := componentOffset + index*mpClientComponentEntryBytes
		enable := binary.LittleEndian.Uint32(buffer[entryOffset : entryOffset+4])
		hresult := binary.LittleEndian.Uint32(buffer[entryOffset+4 : entryOffset+8])
		if enable > 1 || !defenderHRESULTPlausible(hresult) {
			return status, false
		}
		status.componentEnabled[index] = enable == 1
		if enable == 1 {
			enabledCount++
		}
	}
	expiration := binary.LittleEndian.Uint64(buffer[componentOffset+mpClientComponentCount*mpClientComponentEntryBytes:])
	if expiration != 0 {
		expires, ok := winFileTimeToTime(expiration)
		if !ok || expires.Year() < 2000 || expires.Year() > 2200 {
			return status, false
		}
	}
	if enabledCount == 0 && productStatus&mpStatusServiceUnavailable == 0 {
		return status, false
	}
	status.valid = true
	status.productStatus = productStatus
	return status, true
}

func defenderScanRecordPlausible(buffer []byte, offset int) bool {
	if offset+24 > len(buffer) {
		return false
	}
	scanType := binary.LittleEndian.Uint32(buffer[offset : offset+4])
	source := binary.LittleEndian.Uint32(buffer[offset+4 : offset+8])
	return scanType <= 3 && source <= 10
}

func defenderHRESULTPlausible(value uint32) bool {
	return value == 0 || value&0x80000000 != 0
}
