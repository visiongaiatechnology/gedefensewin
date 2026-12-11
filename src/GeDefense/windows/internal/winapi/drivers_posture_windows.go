// STATUS: DIAMANT VGT SUPREME
//go:build windows

package winapi

import (
	"crypto/sha256"
	"debug/pe"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	maxLoadedDeviceDrivers = 1024
)

var (
	procK32EnumDeviceDrivers       = kernel32.NewProc("K32EnumDeviceDrivers")
	procK32GetDeviceDriverFileName = kernel32.NewProc("K32GetDeviceDriverFileNameW")
	procPsapiEnumDeviceDrivers     = psapiWin.NewProc("EnumDeviceDrivers")
	procPsapiGetDeviceDriverFile   = psapiWin.NewProc("GetDeviceDriverFileNameW")
)

// LoadedDriverEntry represents a currently mapped Ring-0 kernel image returned
// directly from NtQuerySystemInformation/EnumDeviceDrivers (catching hit-and-run
// BYOVD loads even after Registry service deletion).
type LoadedDriverEntry struct {
	BaseAddress      uintptr  `json:"baseAddress"`
	ImagePath        string   `json:"imagePath"`
	DangerousImports []string `json:"dangerousImports,omitempty"`
}

// ExtendedPosture implements the 7-point Windows exploit/spyware posture score.
type ExtendedPosture struct {
	SecureBootEnabled       bool   `json:"secureBootEnabled"`
	HVCIEnabled             bool   `json:"hvciEnabled"`
	VBSConfigured           bool   `json:"vbsConfigured"`
	RunAsPPLEnabled         bool   `json:"runAsPplEnabled"`
	CredentialGuardEnabled  bool   `json:"credentialGuardEnabled"`
	WDigestDisabled         bool   `json:"wdigestDisabled"`
	VulnerableDriverBlockOn bool   `json:"vulnerableDriverBlocklistOn"`
	Score                   int    `json:"score"`
	MaxScore                int    `json:"maxScore"`
	Digest                  string `json:"digest"`
}

// BootBaselineRecord tracks persisted TPM/WBCL digests to spot UEFI/ESP tampering.
type BootBaselineRecord struct {
	UpdatedUTC        time.Time `json:"updatedUtc"`
	WBCLSHA256        string    `json:"wbclSha256"`
	PCRTableSHA256    string    `json:"pcrTableSha256"`
	SecureBootEnabled bool      `json:"secureBootEnabled"`
}

var dangerousDriverImports = map[string]struct{}{
	"MmMapIoSpace":          {},
	"MmMapIoSpaceEx":        {},
	"ZwMapViewOfSection":    {},
	"ZwOpenSection":         {},
	"ZwOpenProcess":         {},
	"MmGetPhysicalAddress":  {},
	"HalGetBusDataByOffset": {},
}

// EnumerateLoadedDeviceDrivers queries all loaded kernel driver images in RAM.
func EnumerateLoadedDeviceDrivers() ([]LoadedDriverEntry, error) {
	addrs := make([]uintptr, maxLoadedDeviceDrivers)
	var needed uint32
	r1, _, callErr := procK32EnumDeviceDrivers.Call(
		uintptr(unsafe.Pointer(&addrs[0])),
		uintptr(len(addrs))*unsafe.Sizeof(uintptr(0)),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r1 == 0 {
		r1, _, callErr = procPsapiEnumDeviceDrivers.Call(
			uintptr(unsafe.Pointer(&addrs[0])),
			uintptr(len(addrs))*unsafe.Sizeof(uintptr(0)),
			uintptr(unsafe.Pointer(&needed)),
		)
		if r1 == 0 {
			return nil, fmt.Errorf("EnumDeviceDrivers: %w", errnoResult(callErr))
		}
	}
	count := int(needed / uint32(unsafe.Sizeof(uintptr(0))))
	if count > len(addrs) {
		count = len(addrs)
	}
	systemRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if systemRoot == "" {
		systemRoot = `C:\Windows`
	}

	out := make([]LoadedDriverEntry, 0, count)
	var pathBuf [512]uint16
	for i := 0; i < count; i++ {
		if addrs[i] == 0 {
			continue
		}
		lenRead, _, _ := procK32GetDeviceDriverFileName.Call(addrs[i], uintptr(unsafe.Pointer(&pathBuf[0])), uintptr(len(pathBuf)))
		if lenRead == 0 {
			lenRead, _, _ = procPsapiGetDeviceDriverFile.Call(addrs[i], uintptr(unsafe.Pointer(&pathBuf[0])), uintptr(len(pathBuf)))
		}
		if lenRead == 0 {
			continue
		}
		raw := syscall.UTF16ToString(pathBuf[:])
		norm := normalizeKernelImagePath(raw, systemRoot)
		if norm == "" {
			continue
		}
		out = append(out, LoadedDriverEntry{
			BaseAddress: addrs[i],
			ImagePath:   norm,
		})
	}
	if len(out) == 0 {
		return nil, errors.New("EnumDeviceDrivers returned zero readable kernel driver entries (elevated/LocalSystem privilege required)")
	}
	return out, nil
}

// InspectDriverPEImports inspects a PE driver image for physical-memory / handle
// abuse imports (Candiru physmem.sys, RTCore64, WinRing0 class primitives).
func InspectDriverPEImports(path string) ([]string, error) {
	f, err := pe.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	syms, err := f.ImportedSymbols()
	if err != nil {
		return nil, err
	}
	var hits []string
	seen := make(map[string]struct{}, 4)
	for _, sym := range syms {
		fn, _, _ := strings.Cut(sym, ":")
		if _, match := dangerousDriverImports[fn]; match {
			if _, dup := seen[fn]; !dup {
				seen[fn] = struct{}{}
				hits = append(hits, fn)
			}
		}
	}
	return hits, nil
}

// ReadExtendedPosture evaluates all 7 core Windows anti-spyware hardware &
// OS hardening posture controls.
func ReadExtendedPosture() (ExtendedPosture, error) {
	p := ExtendedPosture{MaxScore: 7, WDigestDisabled: true}

	if v, err := readWinRegDWORD(syscall.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SecureBoot\State`, "UEFISecureBootEnabled"); err == nil && v == 1 {
		p.SecureBootEnabled = true
	}
	if v, err := readWinRegDWORD(syscall.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity`, "Enabled"); err == nil && v == 1 {
		p.HVCIEnabled = true
	}
	if v, err := readWinRegDWORD(syscall.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\DeviceGuard`, "EnableVirtualizationBasedSecurity"); err == nil && v == 1 {
		p.VBSConfigured = true
	}
	if v, err := readWinRegDWORD(syscall.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL"); err == nil && (v == 1 || v == 2) {
		p.RunAsPPLEnabled = true
	}
	if v, err := readWinRegDWORD(syscall.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\DeviceGuard`, "LsaCfgFlags"); err == nil && (v == 1 || v == 2) {
		p.CredentialGuardEnabled = true
	}
	if v, err := readWinRegDWORD(syscall.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential"); err == nil && v == 1 {
		p.WDigestDisabled = false
	}
	if v, err := readWinRegDWORD(syscall.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\CI\Config`, "VulnerableDriverBlocklistEnable"); err == nil && v == 1 {
		p.VulnerableDriverBlockOn = true
	}

	checks := []bool{
		p.SecureBootEnabled, p.HVCIEnabled, p.VBSConfigured,
		p.RunAsPPLEnabled, p.CredentialGuardEnabled, p.WDigestDisabled, p.VulnerableDriverBlockOn,
	}
	for _, ok := range checks {
		if ok {
			p.Score++
		}
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%v|%d", checks, p.Score)))
	p.Digest = hex.EncodeToString(sum[:])
	return p, nil
}

// VerifyAndSaveBootBaseline compares current TPM PCRTable/WBCL digests against
// baselinePath (creating the baseline on first boot) to detect FinSpy/UEFI drift.
func VerifyAndSaveBootBaseline(baselinePath string, current BootPosture) (drifted bool, reason string, err error) {
	if !current.TPMAvailable && !current.WBCLAvailable {
		return false, "", nil
	}
	raw, readErr := os.ReadFile(baselinePath)
	if readErr != nil {
		if !errors.Is(readErr, os.ErrNotExist) {
			return false, "", readErr
		}
		if mkErr := os.MkdirAll(filepath.Dir(baselinePath), 0o700); mkErr != nil {
			return false, "", mkErr
		}
		rec := BootBaselineRecord{
			UpdatedUTC:        time.Now().UTC(),
			WBCLSHA256:        current.WBCLSHA256,
			PCRTableSHA256:    current.PCRTableSHA256,
			SecureBootEnabled: current.SecureBootEnabled,
		}
		out, _ := json.MarshalIndent(rec, "", "  ")
		return false, "", os.WriteFile(baselinePath, out, 0o600)
	}

	var prev BootBaselineRecord
	if err := json.Unmarshal(raw, &prev); err != nil {
		return false, "", err
	}
	if prev.SecureBootEnabled && !current.SecureBootEnabled {
		return true, "secure_boot_disabled", nil
	}
	if prev.WBCLSHA256 != "" && current.WBCLSHA256 != "" && !strings.EqualFold(prev.WBCLSHA256, current.WBCLSHA256) {
		return true, "wbcl_measured_boot_changed", nil
	}
	if prev.PCRTableSHA256 != "" && current.PCRTableSHA256 != "" && !strings.EqualFold(prev.PCRTableSHA256, current.PCRTableSHA256) {
		return true, "tpm_pcr_table_changed", nil
	}
	return false, "", nil
}

func normalizeKernelImagePath(raw, systemRoot string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, `\systemroot\`) {
		return filepath.Clean(systemRoot + s[len(`\systemroot`):])
	}
	if strings.HasPrefix(lower, `\??\`) {
		return filepath.Clean(s[4:])
	}
	return filepath.Clean(s)
}
