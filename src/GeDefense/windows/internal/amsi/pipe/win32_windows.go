// STATUS: DIAMANT VGT SUPREME
package pipe

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

var (
	kernel32Conn = syscall.NewLazyDLL("kernel32.dll")

	procCreateNamedPipeW          = kernel32Conn.NewProc("CreateNamedPipeW")
	procConnectNamedPipe          = kernel32Conn.NewProc("ConnectNamedPipe")
	procCreateEventW              = kernel32Conn.NewProc("CreateEventW")
	procResetEvent                = kernel32Conn.NewProc("ResetEvent")
	procGetOverlappedResult       = kernel32Conn.NewProc("GetOverlappedResult")
	procGetNamedPipeClientProcess = kernel32Conn.NewProc("GetNamedPipeClientProcessId")
	procCreateFileW               = kernel32Conn.NewProc("CreateFileW")
)

func createEvent() (syscall.Handle, error) {
	result, _, callErr := procCreateEventW.Call(0, 1, 0, 0)
	if result == 0 {
		return 0, fmt.Errorf("amsi pipe: CreateEventW: %w", callError(callErr))
	}
	return syscall.Handle(result), nil
}

func resetEvent(event syscall.Handle) error {
	if event == 0 {
		return errors.New("amsi pipe: event handle required")
	}
	result, _, callErr := procResetEvent.Call(uintptr(event))
	if result == 0 {
		return fmt.Errorf("amsi pipe: ResetEvent: %w", callError(callErr))
	}
	return nil
}

func getOverlappedResult(handle syscall.Handle, overlapped *syscall.Overlapped, transferred *uint32) error {
	return getOverlappedResultWait(handle, overlapped, transferred, false)
}

func getOverlappedResultWait(handle syscall.Handle, overlapped *syscall.Overlapped, transferred *uint32, wait bool) error {
	waitFlag := uintptr(0)
	if wait {
		waitFlag = 1
	}
	result, _, callErr := procGetOverlappedResult.Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(overlapped)),
		uintptr(unsafe.Pointer(transferred)),
		waitFlag,
	)
	if result == 0 {
		return callError(callErr)
	}
	return nil
}

// cancelAndReapOverlapped cancels a pending overlapped operation and blocks
// until the kernel completes it (bWait=TRUE) so the caller's OVERLAPPED struct
// and I/O buffer are never freed or reused while still referenced by an IRP.
func cancelAndReapOverlapped(handle syscall.Handle, overlapped *syscall.Overlapped) error {
	cancelErr := syscall.CancelIoEx(handle, overlapped)
	if cancelErr != nil && !errors.Is(cancelErr, syscall.Errno(errorNotFound)) {
		return cancelErr
	}
	var transferred uint32
	if resultErr := getOverlappedResultWait(handle, overlapped, &transferred, true); resultErr != nil &&
		!errors.Is(resultErr, syscall.Errno(errorOperationAborted)) {
		return resultErr
	}
	return nil
}

func dialPipe(namePtr *uint16) (syscall.Handle, error) {
	result, _, callErr := procCreateFileW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(genericRead|genericWrite),
		0,
		0,
		uintptr(openExisting),
		0,
		0,
	)
	handle := syscall.Handle(result)
	if result == 0 || handle == syscall.InvalidHandle {
		return 0, callError(callErr)
	}
	return handle, nil
}

func closeHandle(handle syscall.Handle) {
	if handle == 0 || handle == syscall.InvalidHandle {
		return
	}
	_ = syscall.CloseHandle(handle)
}
