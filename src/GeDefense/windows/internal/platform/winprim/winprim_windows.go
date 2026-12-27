// STATUS: DIAMANT VGT SUPREME
//go:build windows

package winprim

import (
	"errors"
	"fmt"
	"log"
	"strings"
	"syscall"
)

// Handle is the canonical Win32 handle type shared across winapi subpackages.
type Handle uintptr

// ErrnoResult normalizes ERROR_SUCCESS (syscall.Errno(0)) to nil.
func ErrnoResult(err error) error {
	if err == nil {
		return nil
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == 0 {
		return nil
	}
	return err
}

// UTF16Ptr converts value to a NUL-terminated UTF-16 pointer, rejecting
// embedded NUL bytes.
func UTF16Ptr(value string) (*uint16, error) {
	if strings.IndexByte(value, 0) >= 0 {
		return nil, errors.New("NUL byte rejected")
	}
	return syscall.UTF16PtrFromString(value)
}

// CheckBOOL consults GetLastError only after an API reports failure.
func CheckBOOL(operation string, result uintptr, callErr error) error {
	if result != 0 {
		return nil
	}
	if err := ErrnoResult(callErr); err != nil {
		return fmt.Errorf("%s: %w", operation, err)
	}
	return fmt.Errorf("%s failed", operation)
}

// CheckHRESULT checks the signed HRESULT itself, not the thread's last error.
func CheckHRESULT(operation string, result uintptr) error {
	if int32(result) < 0 {
		return fmt.Errorf("%s failed (HRESULT 0x%08x)", operation, uint32(result))
	}
	return nil
}

// ReportError logs best-effort UI/cleanup failures where a callback cannot
// return an error.
func ReportError(operation string, err error) {
	if err != nil {
		log.Printf("%s: %v", operation, err)
	}
}
