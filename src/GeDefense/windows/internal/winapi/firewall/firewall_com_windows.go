// STATUS: PLATIN VGT SUPREME
//go:build windows

package firewall

import (
	"errors"
	"fmt"
	"github.com/visiongaiatechnology/gedefense/windows/internal/platform/winprim"
	"runtime"
	"syscall"
	"unsafe"
)

// Native Windows Firewall COM bindings (netfw.h, Windows SDK 10.0.26100).
//
// The previous MHX control plane managed the operator application-allow rules
// through `New-NetFirewallRule` / `Get-NetFirewallRule` / `Remove-NetFirewallRule`
// inside a signed PowerShell transaction that ran once per minute. This file is
// the native replacement for the periodic read/verify/diff path. It uses the
// documented `INetFwPolicy2` surface (the same rule store the PowerShell
// cmdlets use), so rules created by either side remain interchangeable.
//
// Every vtable index below is verified against netfw.h:
//   INetFwPolicy2 : IDispatch, get_Rules = slot 18, get_DefaultOutboundAction = 25
//   INetFwRules   : IDispatch, get_Count = 7, Add = 8, Remove = 9, get__NewEnum = 11
//   INetFwRule    : IDispatch, get_Name = 7, put_Name = 8, get_ApplicationName = 11,
//                   put_ApplicationName = 12, get_Protocol = 15, put_Protocol = 16,
//                   get_Direction = 27, put_Direction = 28, get_Enabled = 33,
//                   put_Enabled = 34, get_Grouping = 35, put_Grouping = 36,
//                   get_Profiles = 37, put_Profiles = 38, get_Action = 41, put_Action = 42
//
// COM interface pointers are kept as unsafe.Pointer, never as uintptr, so the
// Go garbage collector and vet's unsafeptr analyzer see a real pointer value.

const (
	fwCOINITApartmentThreaded uint32 = 0x00000002
	fwCLSCTXAll               uint32 = 0x00000017
	fwVTDispatch              uint16 = 9
	fwHResultSOk              int32  = 0
	fwHResultSFalse           int32  = 1
	fwHResultAccessDenied     uint32 = 0x80070005
	fwHResultFail             uint32 = 0x80004005
	fwMaxBSTRChars                   = 32768
	fwMaxFirewallRules               = 8192

	fwDirectionIn  int32 = 1
	fwDirectionOut int32 = 2
	fwActionBlock  int32 = 0
	fwActionAllow  int32 = 1
	fwProtocolAny  int32 = 256
	fwProfileAll   int32 = 0x7FFFFFFF
)

// ErrFirewallAccessDenied is returned when the caller is not allowed to open the
// firewall policy store for mutation. The periodic reconciliation treats this as
// a degraded (not silent) condition.
var ErrFirewallAccessDenied = errors.New("winapi firewall: access denied")

var (
	fwOle32DLL  = syscall.NewLazyDLL("ole32.dll")
	fwOleAutDLL = syscall.NewLazyDLL("oleaut32.dll")

	fwProcCoInitializeEx   = fwOle32DLL.NewProc("CoInitializeEx")
	fwProcCoUninitialize   = fwOle32DLL.NewProc("CoUninitialize")
	fwProcCoCreateInstance = fwOle32DLL.NewProc("CoCreateInstance")
	fwProcSysAllocString   = fwOleAutDLL.NewProc("SysAllocString")
	fwProcSysFreeString    = fwOleAutDLL.NewProc("SysFreeString")
	fwProcVariantClear     = fwOleAutDLL.NewProc("VariantClear")
)

var (
	fwCLSIDNetFwPolicy2 = syscall.GUID{
		Data1: 0xE2B3C97F, Data2: 0x6AE1, Data3: 0x41AC,
		Data4: [8]byte{0x81, 0x7A, 0xF6, 0xF9, 0x21, 0x66, 0xD7, 0xDD},
	}
	fwIIDNetFwPolicy2 = syscall.GUID{
		Data1: 0x98325047, Data2: 0xC671, Data3: 0x4174,
		Data4: [8]byte{0x8D, 0x81, 0xDE, 0xFC, 0xD3, 0xF0, 0x31, 0x86},
	}
	fwCLSIDNetFwRule = syscall.GUID{
		Data1: 0x2C5BC43E, Data2: 0x3369, Data3: 0x4C33,
		Data4: [8]byte{0xAB, 0x0C, 0xBE, 0x94, 0x69, 0x67, 0x7A, 0xF4},
	}
	fwIIDNetFwRule = syscall.GUID{
		Data1: 0xAF230D27, Data2: 0xBABA, Data3: 0x4E42,
		Data4: [8]byte{0xAC, 0xED, 0xF5, 0x24, 0xF2, 0x2C, 0xFC, 0xE2},
	}
	fwIIDNetFwRules = syscall.GUID{
		Data1: 0x9C4C6277, Data2: 0x5027, Data3: 0x441E,
		Data4: [8]byte{0xAF, 0xAE, 0xCA, 0x1F, 0x54, 0x2D, 0xA0, 0x09},
	}
	// IID_IEnumVARIANT {00020404-0000-0000-C000-000000000046}.
	fwIIDEnumVARIANT = syscall.GUID{
		Data1: 0x00020404, Data2: 0x0000, Data3: 0x0000,
		Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46},
	}
)

// fwPolicy2Vtbl mirrors INetFwPolicy2 up to the methods used here.
type fwPolicy2Vtbl struct {
	queryInterface   uintptr
	addRef           uintptr
	release          uintptr
	getTypeInfoCount uintptr
	getTypeInfo      uintptr
	getIDsOfNames    uintptr
	invoke           uintptr

	getCurrentProfileTypes                          uintptr
	getFirewallEnabled                              uintptr
	putFirewallEnabled                              uintptr
	getExcludedInterfaces                           uintptr
	putExcludedInterfaces                           uintptr
	getBlockAllInboundTraffic                       uintptr
	putBlockAllInboundTraffic                       uintptr
	getNotificationsDisabled                        uintptr
	putNotificationsDisabled                        uintptr
	getUnicastResponsesToMulticastBroadcastDisabled uintptr
	putUnicastResponsesToMulticastBroadcastDisabled uintptr
	getRules                                        uintptr
	getServiceRestriction                           uintptr
	enableRuleGroup                                 uintptr
	isRuleGroupEnabled                              uintptr
	restoreLocalFirewallDefaults                    uintptr
	getDefaultInboundAction                         uintptr
	putDefaultInboundAction                         uintptr
	getDefaultOutboundAction                        uintptr
	putDefaultOutboundAction                        uintptr
	getIsRuleGroupCurrentlyEnabled                  uintptr
	getLocalPolicyModifyState                       uintptr
}

type fwPolicy2 struct {
	vtbl *fwPolicy2Vtbl
}

type fwRulesVtbl struct {
	queryInterface   uintptr
	addRef           uintptr
	release          uintptr
	getTypeInfoCount uintptr
	getTypeInfo      uintptr
	getIDsOfNames    uintptr
	invoke           uintptr

	getCount uintptr
	add      uintptr
	remove   uintptr
	item     uintptr
	newEnum  uintptr
}

type fwRules struct {
	vtbl *fwRulesVtbl
}

type fwRuleVtbl struct {
	queryInterface   uintptr
	addRef           uintptr
	release          uintptr
	getTypeInfoCount uintptr
	getTypeInfo      uintptr
	getIDsOfNames    uintptr
	invoke           uintptr

	getName              uintptr
	putName              uintptr
	getDescription       uintptr
	putDescription       uintptr
	getApplicationName   uintptr
	putApplicationName   uintptr
	getServiceName       uintptr
	putServiceName       uintptr
	getProtocol          uintptr
	putProtocol          uintptr
	getLocalPorts        uintptr
	putLocalPorts        uintptr
	getRemotePorts       uintptr
	putRemotePorts       uintptr
	getLocalAddresses    uintptr
	putLocalAddresses    uintptr
	getRemoteAddresses   uintptr
	putRemoteAddresses   uintptr
	getIcmpTypesAndCodes uintptr
	putIcmpTypesAndCodes uintptr
	getDirection         uintptr
	putDirection         uintptr
	getInterfaces        uintptr
	putInterfaces        uintptr
	getInterfaceTypes    uintptr
	putInterfaceTypes    uintptr
	getEnabled           uintptr
	putEnabled           uintptr
	getGrouping          uintptr
	putGrouping          uintptr
	getProfiles          uintptr
	putProfiles          uintptr
	getEdgeTraversal     uintptr
	putEdgeTraversal     uintptr
	getAction            uintptr
	putAction            uintptr
}

type fwRule struct {
	vtbl *fwRuleVtbl
}

type fwEnumVariantVtbl struct {
	queryInterface uintptr
	addRef         uintptr
	release        uintptr
	next           uintptr
	skip           uintptr
	reset          uintptr
	clone          uintptr
}

type fwEnumVariant struct {
	vtbl *fwEnumVariantVtbl
}

// fwVariant is the VARIANT layout (24 bytes on amd64). Only VT_DISPATCH is
// consumed here: pdispVal starts at offset 8.
type fwVariant struct {
	vt      uint16
	reserve uint16
	pad1    uint32
	value   uint64
	extra   uint64
}

// dispatchPointer reads the VARIANT's pdispVal field without a uintptr-to-pointer
// conversion.
func (v *fwVariant) dispatchPointer() unsafe.Pointer {
	if v == nil || v.vt != fwVTDispatch || v.value == 0 {
		return nil
	}
	return *(*unsafe.Pointer)(unsafe.Pointer(&v.value))
}

func fwHResultValue(hr uintptr) int32 {
	return int32(uint32(hr))
}

func fwCheckHResult(operation string, hr uintptr) error {
	value := fwHResultValue(hr)
	if value == fwHResultSOk {
		return nil
	}
	if uint32(hr) == fwHResultAccessDenied {
		return fmt.Errorf("%s: %w", operation, ErrFirewallAccessDenied)
	}
	return fmt.Errorf("%s failed (HRESULT 0x%08x)", operation, uint32(hr))
}

func fwCall(method uintptr, this uintptr, args ...uintptr) uintptr {
	if method == 0 || this == 0 {
		return uintptr(fwHResultFail)
	}
	callArgs := make([]uintptr, 0, len(args)+1)
	callArgs = append(callArgs, this)
	callArgs = append(callArgs, args...)
	result, _, _ := syscall.SyscallN(method, callArgs...)
	return result
}

func (p *fwPolicy2) release() {
	if p != nil && p.vtbl != nil {
		fwCall(p.vtbl.release, uintptr(unsafe.Pointer(p)))
	}
}

func (r *fwRules) release() {
	if r != nil && r.vtbl != nil {
		fwCall(r.vtbl.release, uintptr(unsafe.Pointer(r)))
	}
}

func (r *fwRule) release() {
	if r != nil && r.vtbl != nil {
		fwCall(r.vtbl.release, uintptr(unsafe.Pointer(r)))
	}
}

func (e *fwEnumVariant) release() {
	if e != nil && e.vtbl != nil {
		fwCall(e.vtbl.release, uintptr(unsafe.Pointer(e)))
	}
}

// fwRunInCOM initialises the COM apartment on a locked OS thread for the
// duration of one native firewall operation. Every object created inside fn is
// released before fn returns, so no COM pointer survives the apartment.
func fwRunInCOM(fn func() error) error {
	if fn == nil {
		return errors.New("winapi firewall: nil operation")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	hr, _, _ := fwProcCoInitializeEx.Call(0, uintptr(fwCOINITApartmentThreaded))
	value := fwHResultValue(hr)
	if value != fwHResultSOk && value != fwHResultSFalse {
		return fmt.Errorf("winapi firewall: CoInitializeEx failed (HRESULT 0x%08x)", uint32(hr))
	}
	defer fwProcCoUninitialize.Call()
	return fn()
}

func fwCreateComInstance(clsid, iid *syscall.GUID, target *unsafe.Pointer) error {
	if clsid == nil || iid == nil || target == nil {
		return errors.New("winapi firewall: invalid COM creation request")
	}
	*target = nil
	hr, _, _ := fwProcCoCreateInstance.Call(
		uintptr(unsafe.Pointer(clsid)),
		0,
		uintptr(fwCLSCTXAll),
		uintptr(unsafe.Pointer(iid)),
		uintptr(unsafe.Pointer(target)),
	)
	if err := fwCheckHResult("CoCreateInstance", hr); err != nil {
		return err
	}
	if *target == nil {
		return errors.New("winapi firewall: CoCreateInstance returned no object")
	}
	return nil
}

func fwOpenPolicy2() (*fwPolicy2, error) {
	var pointer unsafe.Pointer
	if err := fwCreateComInstance(&fwCLSIDNetFwPolicy2, &fwIIDNetFwPolicy2, &pointer); err != nil {
		return nil, err
	}
	return (*fwPolicy2)(pointer), nil
}

func (p *fwPolicy2) rules() (*fwRules, error) {
	if p == nil {
		return nil, errors.New("winapi firewall: policy object unavailable")
	}
	var pointer unsafe.Pointer
	hr := fwCall(p.vtbl.getRules, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&pointer)))
	if err := fwCheckHResult("INetFwPolicy2::get_Rules", hr); err != nil {
		return nil, err
	}
	if pointer == nil {
		return nil, errors.New("winapi firewall: policy rule collection unavailable")
	}
	return (*fwRules)(pointer), nil
}

func (p *fwPolicy2) defaultOutboundAction(profile int32) (int32, error) {
	if p == nil {
		return -1, errors.New("winapi firewall: policy object unavailable")
	}
	var action int32
	hr := fwCall(
		p.vtbl.getDefaultOutboundAction,
		uintptr(unsafe.Pointer(p)),
		uintptr(profile),
		uintptr(unsafe.Pointer(&action)),
	)
	if err := fwCheckHResult("INetFwPolicy2::get_DefaultOutboundAction", hr); err != nil {
		return -1, err
	}
	return action, nil
}

func (p *fwPolicy2) defaultInboundAction(profile int32) (int32, error) {
	if p == nil {
		return -1, errors.New("winapi firewall: policy object unavailable")
	}
	var action int32
	hr := fwCall(
		p.vtbl.getDefaultInboundAction,
		uintptr(unsafe.Pointer(p)),
		uintptr(profile),
		uintptr(unsafe.Pointer(&action)),
	)
	if err := fwCheckHResult("INetFwPolicy2::get_DefaultInboundAction", hr); err != nil {
		return -1, err
	}
	return action, nil
}

func (p *fwPolicy2) firewallEnabled(profile int32) (bool, error) {
	if p == nil {
		return false, errors.New("winapi firewall: policy object unavailable")
	}
	var enabled int16
	hr := fwCall(
		p.vtbl.getFirewallEnabled,
		uintptr(unsafe.Pointer(p)),
		uintptr(profile),
		uintptr(unsafe.Pointer(&enabled)),
	)
	if err := fwCheckHResult("INetFwPolicy2::get_FirewallEnabled", hr); err != nil {
		return false, err
	}
	return enabled != 0, nil
}

func fwNewBSTR(value string) (unsafe.Pointer, error) {
	if value == "" {
		return nil, nil
	}
	pointer, err := winprim.UTF16Ptr(value)
	if err != nil {
		return nil, err
	}
	bstr, _, _ := fwProcSysAllocString.Call(uintptr(unsafe.Pointer(pointer)))
	runtime.KeepAlive(pointer)
	if bstr == 0 {
		return nil, errors.New("winapi firewall: SysAllocString failed")
	}
	return *(*unsafe.Pointer)(unsafe.Pointer(&bstr)), nil
}

func fwFreeBSTR(bstr unsafe.Pointer) {
	if bstr != nil {
		fwProcSysFreeString.Call(uintptr(bstr))
	}
}

// fwReadBSTR decodes a BSTR returned by COM with a hard character bound so a
// malformed response cannot force unbounded scanning.
func fwReadBSTR(bstr unsafe.Pointer) string {
	if bstr == nil {
		return ""
	}
	return utf16PtrToString((*uint16)(bstr))
}

// fwClearVariant hands the VARIANT back to OLE. VariantClear releases the
// contained interface/BSTR reference and zeroes the value, which keeps the
// reference counting correct even for unexpected variant types.
func fwClearVariant(variant *fwVariant) {
	if variant == nil {
		return
	}
	fwProcVariantClear.Call(uintptr(unsafe.Pointer(variant)))
}

// fwReleaseUnknown releases a raw COM interface pointer through its slot-2
// IUnknown::Release entry.
func fwReleaseUnknown(pointer unsafe.Pointer) {
	if pointer == nil {
		return
	}
	vtbl := *(**uintptr)(pointer)
	if vtbl == nil {
		return
	}
	release := *(*uintptr)(unsafe.Add(unsafe.Pointer(vtbl), uintptr(2)*unsafe.Sizeof(uintptr(0))))
	fwCall(release, uintptr(pointer))
}

// fwQueryInterface returns an AddRef'ed interface pointer for iid.
func fwQueryInterface(pointer unsafe.Pointer, iid *syscall.GUID) (unsafe.Pointer, error) {
	if pointer == nil || iid == nil {
		return nil, errors.New("winapi firewall: invalid QueryInterface request")
	}
	vtbl := *(**uintptr)(pointer)
	if vtbl == nil {
		return nil, errors.New("winapi firewall: object vtable unavailable")
	}
	queryInterface := *(*uintptr)(unsafe.Pointer(vtbl))
	var target unsafe.Pointer
	hr := fwCall(queryInterface, uintptr(pointer), uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&target)))
	if err := fwCheckHResult("IUnknown::QueryInterface", hr); err != nil {
		return nil, err
	}
	if target == nil {
		return nil, fmt.Errorf("winapi firewall: QueryInterface returned no object (HRESULT 0x%08x)", uint32(hr))
	}
	return target, nil
}
