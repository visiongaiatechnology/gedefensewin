// STATUS: DIAMANT VGT SUPREME
package pipe

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

// pipeSDDL is the security descriptor of the broker pipe.
//
// Design rationale: the AMSI provider DLL is loaded into arbitrary host
// processes owned by arbitrary users, including AppContainer hosts. A pipe
// DACL that only admits SYSTEM would guarantee that the provider can never
// reach the broker, so authenticated users and application packages need
// read/write access. The grant is intentionally limited to generic read/write
// (no WRITE_DAC, no FILE_ALL_ACCESS, no synchronization abuse) and
// PIPE_REJECT_REMOTE_CLIENTS blocks network clients on top of it. Requests are
// validated as hostile input and can never trigger a privileged action; the
// residual trust model is documented in internal/amsi/doc.go.
const pipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)(A;;GRGW;;;AC)"

// sddlRevision1 is SDDL_REVISION_1.
const sddlRevision1 = 1

// securityAttributes mirrors SECURITY_ATTRIBUTES from the Windows API.
type securityAttributes struct {
	length        uint32
	descriptor    unsafe.Pointer
	inheritHandle int32
}

var (
	advapi32Pipe = syscall.NewLazyDLL("advapi32.dll")
	kernel32Pipe = syscall.NewLazyDLL("kernel32.dll")

	procConvertSDDLToSD = advapi32Pipe.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procLocalFree       = kernel32Pipe.NewProc("LocalFree")
)

// newPipeSecurityAttributes converts the fixed pipe SDDL into a self-relative
// security descriptor. A failure is fatal for the server: the pipe is never
// created with a default (potentially wider) DACL.
func newPipeSecurityAttributes(sddl string) (*securityAttributes, error) {
	name, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("amsi pipe: encode security descriptor: %w", err)
	}
	var descriptor unsafe.Pointer
	result, _, callErr := procConvertSDDLToSD.Call(
		uintptr(unsafe.Pointer(name)),
		uintptr(sddlRevision1),
		uintptr(unsafe.Pointer(&descriptor)),
		0,
	)
	if result == 0 || descriptor == nil {
		return nil, fmt.Errorf("amsi pipe: ConvertStringSecurityDescriptorToSecurityDescriptorW: %w", callError(callErr))
	}
	return &securityAttributes{
		length:        uint32(unsafe.Sizeof(securityAttributes{})),
		descriptor:    descriptor,
		inheritHandle: 0,
	}, nil
}

// free releases the local security descriptor. The kernel copies the DACL when
// a pipe instance is created, so instances keep their protection after free.
func (attributes *securityAttributes) free() {
	if attributes == nil || attributes.descriptor == nil {
		return
	}
	_, _, _ = procLocalFree.Call(uintptr(attributes.descriptor))
	attributes.descriptor = nil
}

// callError converts a LazyProc error return into a typed error. LazyProc.Call
// always returns a non-nil syscall.Errno, including Errno(0) on success, so the
// caller must only use this after checking the primary return value.
func callError(callErr error) error {
	if callErr == nil {
		return errors.New("win32 call failed without error detail")
	}
	if errno, ok := callErr.(syscall.Errno); ok {
		if errno == 0 {
			return errors.New("win32 call failed without error detail")
		}
		return errno
	}
	return callErr
}
