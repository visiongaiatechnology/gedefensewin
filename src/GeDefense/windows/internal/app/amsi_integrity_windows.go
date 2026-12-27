// STATUS: DIAMANT VGT SUPREME
//go:build windows

package app

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/visiongaiatechnology/gedefense/windows/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

const (
	amsiProviderCLSID   = `{B2D685BE-C455-4C5E-A5E7-7CCE48C759C9}`
	amsiPinFileName     = "VgtAmsiProvider.dll.sha256"
	maxAMSIProviderSize = 16 << 20
	seFileObject        = 1
	daclSecInfo         = 4
	sddlRevision1       = 1
)

var (
	advapi32Integrity      = syscall.NewLazyDLL("advapi32.dll")
	procGetNamedSecInfoW   = advapi32Integrity.NewProc("GetNamedSecurityInfoW")
	procConvertSDToSDDLStr = advapi32Integrity.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
)

type amsiIntegrityReport struct {
	Path         string
	SHA256       string
	PinnedSHA256 string
	DACLOk       bool
	Status       string // "unsigned-sha256-pinned" | "unsigned-dacl-ok" | "not-registered" | "mismatch" | "weak-dacl" | "error"
	Detail       string
}

// verifyAMSIProviderIntegrity checks the unsigned VgtAmsiProvider.dll without
// requiring paid Authenticode signing (confirmed VGT constraint):
//   - regular non-reparse file under bounded size,
//   - SHA-256 computed via reparse-safe handle and verified against an optional
//     sidecar pin (VgtAmsiProvider.dll.sha256),
//   - DACL rejects write/modify/full/ownership ACEs for untrusted principals.
func verifyAMSIProviderIntegrity(dataRoot string, ledger *evidence.Ledger) amsiIntegrityReport {
	dllPath := resolveAMSIProviderPath()
	report := amsiIntegrityReport{Path: dllPath, Status: "not-registered"}
	if dllPath == "" {
		return report
	}
	file, before, err := winapi.OpenRegularFileNoReparse(dllPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			report.Detail = "provider DLL not present"
			return report
		}
		report.Status = "error"
		report.Detail = err.Error()
		appendAMSIIntegrityLedger(ledger, report)
		return report
	}
	defer func() { _ = file.Close() }()
	if before.Size <= 0 || before.Size > maxAMSIProviderSize {
		report.Status = "error"
		report.Detail = "provider DLL size out of bounds"
		appendAMSIIntegrityLedger(ledger, report)
		return report
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, io.LimitReader(file, maxAMSIProviderSize+1)); err != nil {
		report.Status = "error"
		report.Detail = err.Error()
		appendAMSIIntegrityLedger(ledger, report)
		return report
	}
	report.SHA256 = hex.EncodeToString(hasher.Sum(nil))

	sddl, daclErr := readFileDACLSDDL(dllPath)
	if daclErr != nil {
		report.Status = "error"
		report.Detail = "dacl read failed: " + daclErr.Error()
		appendAMSIIntegrityLedger(ledger, report)
		return report
	}
	weak, reason := hasWeakAMSIProviderDACL(sddl)
	report.DACLOk = !weak
	if weak {
		report.Status = "weak-dacl"
		report.Detail = reason
		appendAMSIIntegrityLedger(ledger, report)
		return report
	}

	pinned, pinErr := loadPinnedAMSIHash(dataRoot, dllPath)
	report.PinnedSHA256 = pinned
	if pinErr != nil {
		report.Status = "error"
		report.Detail = "pin read failed: " + pinErr.Error()
		appendAMSIIntegrityLedger(ledger, report)
		return report
	}
	if pinned != "" {
		if !strings.EqualFold(pinned, report.SHA256) {
			report.Status = "mismatch"
			report.Detail = "sha256 mismatch against pinned sidecar"
			appendAMSIIntegrityLedger(ledger, report)
			return report
		}
		report.Status = "unsigned-sha256-pinned"
		report.Detail = "verified unsigned DLL against pinned sha256 and strict DACL"
	} else {
		report.Status = "unsigned-dacl-ok"
		report.Detail = "unsigned DLL has strict DACL (no sha256 pin sidecar configured)"
	}
	appendAMSIIntegrityLedger(ledger, report)
	return report
}

func appendAMSIIntegrityLedger(ledger *evidence.Ledger, report amsiIntegrityReport) {
	if ledger == nil {
		return
	}
	hashPrefix := report.SHA256
	if len(hashPrefix) > 16 {
		hashPrefix = hashPrefix[:16]
	}
	detail := fmt.Sprintf("status=%s dacl_ok=%t sha256=%s detail=%s", report.Status, report.DACLOk, hashPrefix, report.Detail)
	_ = ledger.Append("amsi.provider.integrity", report.Status, detail)
}

func resolveAMSIProviderPath() string {
	const regKey = `SOFTWARE\Classes\CLSID\` + amsiProviderCLSID + `\InprocServer32`
	if pathPtr, err := syscall.UTF16PtrFromString(regKey); err == nil {
		var hKey syscall.Handle
		if err := syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, pathPtr, 0, syscall.KEY_READ|0x0100, &hKey); err == nil {
			defer func() { _ = syscall.RegCloseKey(hKey) }()
			var valType, size uint32
			if err := syscall.RegQueryValueEx(hKey, nil, nil, &valType, nil, &size); err == nil && size > 0 && size <= 4096 {
				buf := make([]uint16, size/2+1)
				if err := syscall.RegQueryValueEx(hKey, nil, nil, &valType, (*byte)(unsafe.Pointer(&buf[0])), &size); err == nil {
					p := strings.TrimSpace(syscall.UTF16ToString(buf))
					if filepath.IsAbs(p) {
						return filepath.Clean(p)
					}
				}
			}
		}
	}
	pf := strings.TrimSpace(os.Getenv("ProgramFiles"))
	if pf == "" {
		return ""
	}
	return filepath.Join(pf, "VGT", "GeDefense", "bin", "VgtAmsiProvider.dll")
}

func loadPinnedAMSIHash(dataRoot, dllPath string) (string, error) {
	candidates := make([]string, 0, 2)
	if dataRoot != "" {
		candidates = append(candidates, filepath.Join(dataRoot, "keys", amsiPinFileName))
	}
	if dllPath != "" {
		candidates = append(candidates, dllPath+".sha256")
	}
	for _, candidate := range candidates {
		info, err := os.Lstat(candidate)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > 512 {
			return "", errors.New("invalid pin sidecar file")
		}
		raw, err := os.ReadFile(candidate)
		if err != nil {
			return "", err
		}
		fields := strings.Fields(string(raw))
		if len(fields) == 0 || len(fields[0]) != 64 {
			return "", errors.New("invalid sha256 pin encoding")
		}
		if _, err := hex.DecodeString(fields[0]); err != nil {
			return "", errors.New("invalid sha256 pin hex")
		}
		return strings.ToLower(fields[0]), nil
	}
	return "", nil
}

func readFileDACLSDDL(path string) (string, error) {
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	var dacl uintptr
	var sd uintptr
	r1, _, _ := procGetNamedSecInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(seFileObject),
		uintptr(daclSecInfo),
		0,
		0,
		uintptr(unsafe.Pointer(&dacl)),
		0,
		uintptr(unsafe.Pointer(&sd)),
	)
	if r1 != 0 {
		return "", syscall.Errno(r1)
	}
	defer func() {
		if sd != 0 {
			_, _ = syscall.LocalFree(syscall.Handle(sd))
		}
	}()
	var sddlPtr *uint16
	r2, _, callErr := procConvertSDToSDDLStr.Call(
		sd,
		uintptr(sddlRevision1),
		uintptr(daclSecInfo),
		uintptr(unsafe.Pointer(&sddlPtr)),
		0,
	)
	if r2 == 0 || sddlPtr == nil {
		return "", fmt.Errorf("ConvertSecurityDescriptorToStringSecurityDescriptorW: %w", callErr)
	}
	defer func() {
		_, _ = syscall.LocalFree(syscall.Handle(uintptr(unsafe.Pointer(sddlPtr))))
	}()
	return syscall.UTF16ToString((*[1 << 16]uint16)(unsafe.Pointer(sddlPtr))[:]), nil
}
