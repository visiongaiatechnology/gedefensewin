// STATUS: PLATIN VGT SUPREME
//go:build windows

package winapi

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

// PPL (Protected Process Light) launch protection for the antimalware service.
//
// SERVICE_CONFIG_LAUNCH_PROTECTED only takes effect when Windows Code Integrity
// can validate the caller as an ELAM-registered antimalware service. Without an
// installed ELAM driver, the Microsoft-verified signing chain and the matching
// ELAM certificate resource the call fails with ERROR_ACCESS_DENIED (or is
// rejected later by SCM at service start). This wrapper therefore never reports
// success from configuration alone: it re-reads the service configuration and
// verifies the stored value before returning.

const (
	// pplServiceConfigLaunchProtected is SERVICE_CONFIG_LAUNCH_PROTECTED (winsvc.h).
	pplServiceConfigLaunchProtected uint32 = 12

	// SERVICE_LAUNCH_PROTECTED_TYPE values (winsvc.h, Windows 8.1+).
	pplLaunchProtectedNone             uint32 = 0
	pplLaunchProtectedWindows          uint32 = 1
	pplLaunchProtectedWindowsLight     uint32 = 2
	pplLaunchProtectedAntimalwareLight uint32 = 3

	pplSCManagerConnect    uint32 = 0x0001
	pplServiceQueryConfig  uint32 = 0x0001
	pplServiceChangeConfig uint32 = 0x0002
	pplMaxServiceNameChars        = 256
)

var (
	advapi32ServiceProtection = syscall.NewLazyDLL("advapi32.dll")

	procOpenSCManagerProtection        = advapi32ServiceProtection.NewProc("OpenSCManagerW")
	procOpenServiceProtection          = advapi32ServiceProtection.NewProc("OpenServiceW")
	procCloseServiceHandleProtection   = advapi32ServiceProtection.NewProc("CloseServiceHandle")
	procQueryServiceConfig2Protection  = advapi32ServiceProtection.NewProc("QueryServiceConfig2W")
	procChangeServiceConfig2Protection = advapi32ServiceProtection.NewProc("ChangeServiceConfig2W")
)

// ErrPPLUnavailable is returned when PPL launch protection cannot be applied
// because the required ELAM/signing context is not confirmed. It is never
// returned after a successful configuration change.
var ErrPPLUnavailable = errors.New("winapi service protection: PPL launch protection requires an installed ELAM driver, an ELAM-bound service signature and Microsoft MVI authorization")

// PPLContext carries the caller-verified prerequisites for
// SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT. Verification of these facts is the
// installer's responsibility (ELAM resource extraction, Authenticode page-hash
// signature, MVI membership); this wrapper treats them as a gate, not as proof.
type PPLContext struct {
	ELAMCertificateBound   bool
	ServiceBinarySigned    bool
	SignerAuthorizedForMVI bool
}

// Plausible reports whether all mandatory PPL prerequisites are asserted.
func (c PPLContext) Plausible() bool {
	return c.ELAMCertificateBound && c.ServiceBinarySigned && c.SignerAuthorizedForMVI
}

// LaunchProtectionState is the stored SERVICE_LAUNCH_PROTECTED_TYPE value.
type LaunchProtectionState uint32

const (
	// LaunchProtectionNone means the service is not launch-protected.
	LaunchProtectionNone LaunchProtectionState = LaunchProtectionState(pplLaunchProtectedNone)
	// LaunchProtectionWindows is SERVICE_LAUNCH_PROTECTED_WINDOWS (Microsoft only).
	LaunchProtectionWindows LaunchProtectionState = LaunchProtectionState(pplLaunchProtectedWindows)
	// LaunchProtectionWindowsLight is SERVICE_LAUNCH_PROTECTED_WINDOWS_LIGHT.
	LaunchProtectionWindowsLight LaunchProtectionState = LaunchProtectionState(pplLaunchProtectedWindowsLight)
	// LaunchProtectionAntimalwareLight is the antimalware PPL level.
	LaunchProtectionAntimalwareLight LaunchProtectionState = LaunchProtectionState(pplLaunchProtectedAntimalwareLight)
)

// String renders the stored protection state for honest status reporting.
func (s LaunchProtectionState) String() string {
	switch s {
	case LaunchProtectionNone:
		return "none"
	case LaunchProtectionWindows:
		return "windows"
	case LaunchProtectionWindowsLight:
		return "windows_light"
	case LaunchProtectionAntimalwareLight:
		return "antimalware_light"
	default:
		return fmt.Sprintf("unknown_%d", uint32(s))
	}
}

type pplLaunchProtectedInfo struct {
	LaunchProtected uint32
}

// ValidateServiceName enforces the SCM service-name contract before any Win32
// call: bounded length, no NUL, no reserved path separators, no control bytes.
func ValidateServiceName(name string) error {
	if name == "" {
		return errors.New("winapi service protection: service name is required")
	}
	if len(name) > pplMaxServiceNameChars {
		return errors.New("winapi service protection: service name exceeds 256 characters")
	}
	if strings.IndexByte(name, 0) >= 0 {
		return errors.New("winapi service protection: service name contains NUL")
	}
	if strings.ContainsAny(name, `/\`) {
		return errors.New("winapi service protection: service name contains a path separator")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return errors.New("winapi service protection: service name contains a control character")
		}
	}
	return nil
}

// ApplyAntimalwareLightProtection configures the named service for
// SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT and verifies the stored value.
// A missing ELAM/signing context yields a wrapped ErrPPLUnavailable before any
// SCM mutation; a rejected SCM call or an unverified read-back is an error, so
// this function can never report a false success.
func ApplyAntimalwareLightProtection(serviceName string, ctx PPLContext) (LaunchProtectionState, error) {
	if !ctx.Plausible() {
		return LaunchProtectionNone, fmt.Errorf("%w: ELAMCertificateBound=%t ServiceBinarySigned=%t SignerAuthorizedForMVI=%t",
			ErrPPLUnavailable, ctx.ELAMCertificateBound, ctx.ServiceBinarySigned, ctx.SignerAuthorizedForMVI)
	}
	if err := ValidateServiceName(serviceName); err != nil {
		return LaunchProtectionNone, err
	}
	handle, err := openServiceForProtection(serviceName, pplServiceQueryConfig|pplServiceChangeConfig)
	if err != nil {
		return LaunchProtectionNone, err
	}
	defer func() { _, _, _ = procCloseServiceHandleProtection.Call(handle) }()

	info := pplLaunchProtectedInfo{LaunchProtected: pplLaunchProtectedAntimalwareLight}
	result, _, callErr := procChangeServiceConfig2Protection.Call(
		handle,
		uintptr(pplServiceConfigLaunchProtected),
		uintptr(unsafe.Pointer(&info)),
	)
	if result == 0 {
		enableErr := errnoResult(callErr)
		if enableErr == nil {
			enableErr = errors.New("ChangeServiceConfig2W returned FALSE without a Win32 error")
		}
		if errors.Is(enableErr, syscall.ERROR_ACCESS_DENIED) {
			return LaunchProtectionNone, fmt.Errorf("%w: SCM denied the change: %v", ErrPPLUnavailable, enableErr)
		}
		return LaunchProtectionNone, fmt.Errorf("winapi service protection: ChangeServiceConfig2W(%s): %w", serviceName, enableErr)
	}

	stored, err := queryLaunchProtectionHandle(handle)
	if err != nil {
		return LaunchProtectionNone, fmt.Errorf("winapi service protection: unverified configuration change for %s: %w", serviceName, err)
	}
	if stored != LaunchProtectionAntimalwareLight {
		return stored, fmt.Errorf("winapi service protection: configuration change not persisted for %s (stored=%s)", serviceName, stored)
	}
	return stored, nil
}

// LaunchProtectionStateOf reads the stored launch protection state of a service.
func LaunchProtectionStateOf(serviceName string) (LaunchProtectionState, error) {
	if err := ValidateServiceName(serviceName); err != nil {
		return LaunchProtectionNone, err
	}
	handle, err := openServiceForProtection(serviceName, pplServiceQueryConfig)
	if err != nil {
		return LaunchProtectionNone, err
	}
	defer func() { _, _, _ = procCloseServiceHandleProtection.Call(handle) }()
	return queryLaunchProtectionHandle(handle)
}

// DisableLaunchProtection removes launch protection. It is intended for the
// protected service itself during uninstall; a non-protected caller is denied by
// SCM. It verifies the read-back exactly like the apply path.
func DisableLaunchProtection(serviceName string) (LaunchProtectionState, error) {
	if err := ValidateServiceName(serviceName); err != nil {
		return LaunchProtectionNone, err
	}
	handle, err := openServiceForProtection(serviceName, pplServiceQueryConfig|pplServiceChangeConfig)
	if err != nil {
		return LaunchProtectionNone, err
	}
	defer func() { _, _, _ = procCloseServiceHandleProtection.Call(handle) }()

	info := pplLaunchProtectedInfo{LaunchProtected: pplLaunchProtectedNone}
	result, _, callErr := procChangeServiceConfig2Protection.Call(
		handle,
		uintptr(pplServiceConfigLaunchProtected),
		uintptr(unsafe.Pointer(&info)),
	)
	if result == 0 {
		enableErr := errnoResult(callErr)
		if enableErr == nil {
			enableErr = errors.New("ChangeServiceConfig2W returned FALSE without a Win32 error")
		}
		return LaunchProtectionNone, fmt.Errorf("winapi service protection: disable for %s: %w", serviceName, enableErr)
	}
	stored, err := queryLaunchProtectionHandle(handle)
	if err != nil {
		return LaunchProtectionNone, fmt.Errorf("winapi service protection: unverified disable for %s: %w", serviceName, err)
	}
	if stored != LaunchProtectionNone {
		return stored, fmt.Errorf("winapi service protection: disable not persisted for %s (stored=%s)", serviceName, stored)
	}
	return stored, nil
}

func openServiceForProtection(serviceName string, access uint32) (uintptr, error) {
	nameUTF16, err := utf16Ptr(serviceName)
	if err != nil {
		return 0, fmt.Errorf("winapi service protection: service name conversion: %w", err)
	}
	scm, _, scmErr := procOpenSCManagerProtection.Call(0, 0, uintptr(pplSCManagerConnect))
	if scm == 0 {
		openErr := errnoResult(scmErr)
		if errors.Is(openErr, syscall.ERROR_ACCESS_DENIED) {
			return 0, fmt.Errorf("%w: OpenSCManagerW denied: %v", ErrPPLUnavailable, openErr)
		}
		return 0, fmt.Errorf("winapi service protection: OpenSCManagerW: %w", openErr)
	}
	service, _, serviceErr := procOpenServiceProtection.Call(scm, uintptr(unsafe.Pointer(nameUTF16)), uintptr(access))
	_, _, _ = procCloseServiceHandleProtection.Call(scm)
	if service == 0 {
		return 0, fmt.Errorf("winapi service protection: OpenServiceW(%s): %w", serviceName, errnoResult(serviceErr))
	}
	return service, nil
}

func queryLaunchProtectionHandle(serviceHandle uintptr) (LaunchProtectionState, error) {
	var info pplLaunchProtectedInfo
	var needed uint32
	result, _, callErr := procQueryServiceConfig2Protection.Call(
		serviceHandle,
		uintptr(pplServiceConfigLaunchProtected),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
		uintptr(unsafe.Pointer(&needed)),
	)
	if result == 0 {
		queryErr := errnoResult(callErr)
		if queryErr == nil {
			queryErr = errors.New("QueryServiceConfig2W returned FALSE without a Win32 error")
		}
		return LaunchProtectionNone, queryErr
	}
	return LaunchProtectionState(info.LaunchProtected), nil
}
