// STATUS: PLATIN VGT SUPREME
//go:build windows

package winapi

import (
	"errors"
	"fmt"
	"sync"
	"syscall"
	"unsafe"
)

// Read-only Audit Policy query used by the native MHX mode verification. The
// registry and SCM primitives live in registry_windows.go / services_windows.go;
// this file only adds the two native capabilities those cannot provide: the
// per-subcategory audit policy and the SeSecurityPrivilege required to read it.
//
// Identifier names are prefixed with `policy` so this file can coexist with the
// other native bindings in the same package without symbol collisions.

const (
	policyTokenAdjustPrivileges uint32 = 0x0020
	policyTokenQuery            uint32 = 0x0008
	policySePrivilegeEnabled    uint32 = 0x00000002

	// POLICY_AUDIT_EVENT_SUCCESS / POLICY_AUDIT_EVENT_FAILURE.
	policyAuditEventSuccess uint32 = 0x1
	policyAuditEventFailure uint32 = 0x2
)

var (
	policyAdvapi32DLL = syscall.NewLazyDLL("advapi32.dll")
	policyKernel32DLL = syscall.NewLazyDLL("kernel32.dll")

	policyProcGetCurrentProcess      = policyKernel32DLL.NewProc("GetCurrentProcess")
	policyProcOpenProcessToken       = policyAdvapi32DLL.NewProc("OpenProcessToken")
	policyProcLookupPrivilegeValue   = policyAdvapi32DLL.NewProc("LookupPrivilegeValueW")
	policyProcAdjustTokenPrivileges  = policyAdvapi32DLL.NewProc("AdjustTokenPrivileges")
	policyProcCloseHandleToken       = policyKernel32DLL.NewProc("CloseHandle")
	policyProcAuditQuerySystemPolicy = policyAdvapi32DLL.NewProc("AuditQuerySystemPolicy")
	policyProcLocalFree              = policyKernel32DLL.NewProc("LocalFree")

	policyAuditPrivilegeOnce sync.Once
	policyAuditPrivilegeErr  error
)

type policyLUID struct {
	LowPart  uint32
	HighPart int32
}

type policyLUIDAndAttributes struct {
	Luid       policyLUID
	Attributes uint32
}

type policyTokenPrivileges struct {
	PrivilegeCount uint32
	_              uint32
	Privileges     policyLUIDAndAttributes
}

// auditPolicyInformation mirrors AUDIT_POLICY_INFORMATION.
type auditPolicyInformation struct {
	AuditSubcategoryGuid syscall.GUID
	AuditingInformation  uint32
	_                    uint32
	AuditCategoryGuid    syscall.GUID
}

// enablePolicyAuditPrivilege enables SeSecurityPrivilege on the process token.
// AuditQuerySystemPolicy requires it; the signed PowerShell transaction enables
// the same privilege implicitly through auditpol.exe.
func enablePolicyAuditPrivilege() error {
	policyAuditPrivilegeOnce.Do(func() {
		policyAuditPrivilegeErr = adjustPolicyPrivilege("SeSecurityPrivilege")
	})
	return policyAuditPrivilegeErr
}

func adjustPolicyPrivilege(name string) error {
	process, _, _ := policyProcGetCurrentProcess.Call()
	if process == 0 {
		return errors.New("winapi policy: GetCurrentProcess failed")
	}
	var token syscall.Handle
	opened, _, _ := policyProcOpenProcessToken.Call(
		process,
		uintptr(policyTokenAdjustPrivileges|policyTokenQuery),
		uintptr(unsafe.Pointer(&token)),
	)
	if opened == 0 || token == 0 {
		return errors.New("winapi policy: OpenProcessToken failed")
	}
	defer policyProcCloseHandleToken.Call(uintptr(token))
	namePointer, err := utf16Ptr(name)
	if err != nil {
		return err
	}
	var luid policyLUID
	lookup, _, _ := policyProcLookupPrivilegeValue.Call(
		0,
		uintptr(unsafe.Pointer(namePointer)),
		uintptr(unsafe.Pointer(&luid)),
	)
	if lookup == 0 {
		return fmt.Errorf("winapi policy: LookupPrivilegeValue(%q) failed", name)
	}
	state := policyTokenPrivileges{
		PrivilegeCount: 1,
		Privileges: policyLUIDAndAttributes{
			Luid:       luid,
			Attributes: policySePrivilegeEnabled,
		},
	}
	var previous policyTokenPrivileges
	adjusted, _, _ := policyProcAdjustTokenPrivileges.Call(
		uintptr(token),
		0,
		uintptr(unsafe.Pointer(&state)),
		unsafe.Sizeof(previous),
		uintptr(unsafe.Pointer(&previous)),
		0,
	)
	if adjusted == 0 {
		return fmt.Errorf("winapi policy: AdjustTokenPrivileges(%q) failed", name)
	}
	return nil
}

func policyGUIDEqual(left, right syscall.GUID) bool {
	return left.Data1 == right.Data1 && left.Data2 == right.Data2 &&
		left.Data3 == right.Data3 && left.Data4 == right.Data4
}

// AuditSubcategoryEnabled reports whether the given audit subcategory has the
// requested success and/or failure policy enabled. Callers that require
// SeSecurityPrivilege must run as SYSTEM (the GeDefense service does).
func AuditSubcategoryEnabled(subcategory syscall.GUID, eventSuccess, eventFailure bool) (bool, error) {
	if err := enablePolicyAuditPrivilege(); err != nil {
		return false, err
	}
	requested := policyAuditEventSuccess
	if eventSuccess && eventFailure {
		requested = policyAuditEventSuccess | policyAuditEventFailure
	} else if eventFailure {
		requested = policyAuditEventFailure
	}
	var buffer unsafe.Pointer
	result, _, _ := policyProcAuditQuerySystemPolicy.Call(
		uintptr(unsafe.Pointer(&subcategory)),
		1,
		uintptr(unsafe.Pointer(&buffer)),
	)
	if result == 0 || buffer == nil {
		return false, errors.New("winapi policy: AuditQuerySystemPolicy failed")
	}
	defer policyProcLocalFree.Call(uintptr(buffer))
	entry := (*auditPolicyInformation)(buffer)
	if !policyGUIDEqual(entry.AuditSubcategoryGuid, subcategory) {
		return false, errors.New("winapi policy: audit policy response mismatch")
	}
	return entry.AuditingInformation&requested == requested, nil
}
