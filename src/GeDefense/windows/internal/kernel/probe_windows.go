// STATUS: PLATIN VGT SUPREME
//go:build windows

package kernel

import (
	"context"
	"errors"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	kernel32Shield            = syscall.NewLazyDLL("kernel32.dll")
	procDeviceIoControlShield = kernel32Shield.NewProc("DeviceIoControl")
)

// Capability probes the optional VgtShield.sys device and returns the honestly
// verified enforcement mode. A missing or unreachable driver is the expected
// default state and is reported as USER_MODE_ONLY without an error. A context
// cancellation and a nil context are caller errors. The synchronous status
// IOCTL is bounded by the driver to a sub-50 ms response; the context is checked
// before and after the call.
func Capability(ctx context.Context) (Posture, error) {
	if ctx == nil {
		return UserModeOnly(ReasonDriverAbsent), ErrContextRequired
	}
	if err := ctx.Err(); err != nil {
		return UserModeOnly(ReasonContextCancelled), err
	}
	handle, openErr := openShieldDevice()
	if openErr != nil {
		return UserModeOnly(ReasonDriverAbsent), nil
	}
	defer func() { _ = syscall.CloseHandle(handle) }()

	raw := make([]byte, StatusResponseSize)
	if err := shieldDeviceIoControl(handle, iocTLQueryStatus, nil, raw); err != nil {
		if ctx.Err() != nil {
			return UserModeOnly(ReasonContextCancelled), ctx.Err()
		}
		return UserModeOnly(ReasonStatusUnreadable), nil
	}
	if err := ctx.Err(); err != nil {
		return UserModeOnly(ReasonContextCancelled), err
	}
	status, decodeErr := DecodeStatusResponse(raw)
	if decodeErr != nil {
		if errors.Is(decodeErr, ErrProtocolMismatch) {
			return UserModeOnly(ReasonProtocolMismatch), nil
		}
		return UserModeOnly(ReasonProtocolInvalid), nil
	}
	return FromStatus(status), nil
}

func openShieldDevice() (syscall.Handle, error) {
	pathUTF16, err := syscall.UTF16PtrFromString(DeviceUserPath)
	if err != nil {
		return 0, err
	}
	handle, err := syscall.CreateFile(
		pathUTF16,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		0,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return 0, err
	}
	return handle, nil
}

// shieldDeviceIoControl performs one bounded buffered IOCTL. Payload sizes are
// validated locally so a hostile driver response can never overflow the caller
// buffer; the driver is still treated as untrusted for length reporting.
func shieldDeviceIoControl(handle syscall.Handle, code uint32, input, output []byte) error {
	if len(input) > MaxPayloadBytes || len(output) > MaxPayloadBytes {
		return ErrInvalidPayload
	}
	var inputPtr, outputPtr uintptr
	if len(input) > 0 {
		inputPtr = uintptr(unsafe.Pointer(&input[0]))
	}
	if len(output) > 0 {
		outputPtr = uintptr(unsafe.Pointer(&output[0]))
	}
	var returned uint32
	result, _, callErr := procDeviceIoControlShield.Call(
		uintptr(handle),
		uintptr(code),
		inputPtr,
		uintptr(len(input)),
		outputPtr,
		uintptr(len(output)),
		uintptr(unsafe.Pointer(&returned)),
		0,
	)
	runtime.KeepAlive(input)
	runtime.KeepAlive(output)
	if result == 0 {
		return shieldCallError(callErr)
	}
	if uint64(returned) > uint64(len(output)) {
		return ErrInvalidPayload
	}
	return nil
}

func shieldCallError(err error) error {
	if err == nil {
		return ErrDriverUnavailable
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && errno != 0 {
		return errno
	}
	return err
}
