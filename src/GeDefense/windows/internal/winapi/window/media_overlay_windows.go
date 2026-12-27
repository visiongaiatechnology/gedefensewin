// STATUS: DIAMANT VGT SUPREME
//go:build windows

package window

import (
	"fmt"
	"github.com/visiongaiatechnology/gedefense/windows/internal/platform/winprim"
	"syscall"
	"unsafe"
)

const (
	wdaNone               uint32 = 0x00000000
	wdaExcludeFromCapture uint32 = 0x00000011
	maxRawInputDevices           = 128
)

var (
	procGetRegisteredRawInputDevices = user32.NewProc("GetRegisteredRawInputDevices")
	procSetWindowDisplayAffinity     = user32.NewProc("SetWindowDisplayAffinity")
	procGetWindowDisplayAffinity     = user32.NewProc("GetWindowDisplayAffinity")
)

type rawInputDevice struct {
	UsagePage  uint16
	Usage      uint16
	Flags      uint32
	HwndTarget uintptr
}

// RawInputListener captures one globally registered RawInput sink.
type RawInputListener struct {
	UsagePage uint16 `json:"usagePage"`
	Usage     uint16 `json:"usage"`
	Flags     uint32 `json:"flags"`
	IsKeylog  bool   `json:"isKeylog"`
}

// EnumerateRawInputListeners inspects global registered HID/Keyboard raw input
// sinks that surveillance/keylogger implants register via RegisterRawInputDevices.
func EnumerateRawInputListeners() ([]RawInputListener, error) {
	var count uint32
	elemSize := uint32(unsafe.Sizeof(rawInputDevice{}))
	_, _, _ = procGetRegisteredRawInputDevices.Call(0, uintptr(unsafe.Pointer(&count)), uintptr(elemSize))
	if count == 0 {
		return []RawInputListener{}, nil
	}
	if count > maxRawInputDevices {
		count = maxRawInputDevices
	}
	buf := make([]rawInputDevice, count)
	ret, _, callErr := procGetRegisteredRawInputDevices.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&count)), uintptr(elemSize))
	if int32(ret) < 0 {
		return nil, fmt.Errorf("GetRegisteredRawInputDevices: %w", winprim.ErrnoResult(callErr))
	}
	if int(ret) < len(buf) {
		buf = buf[:int(ret)]
	}
	out := make([]RawInputListener, 0, len(buf))
	for _, dev := range buf {
		// Generic Desktop Page (0x01) + Keyboard (0x06) with RIDEV_INPUTSINK (0x00000100)
		isKeylog := dev.UsagePage == 0x01 && dev.Usage == 0x06 && (dev.Flags&0x00000100 != 0)
		out = append(out, RawInputListener{
			UsagePage: dev.UsagePage,
			Usage:     dev.Usage,
			Flags:     dev.Flags,
			IsKeylog:  isKeylog,
		})
	}
	return out, nil
}

// ProtectWindowFromCapture marks hwnd with WDA_EXCLUDEFROMCAPTURE so screen
// scrapers / spyware Desktop Duplication cannot read sensitive GeDefense UI.
func ProtectWindowFromCapture(hwnd uintptr) error {
	if hwnd == 0 {
		return nil
	}
	ok, _, callErr := procSetWindowDisplayAffinity.Call(hwnd, uintptr(wdaExcludeFromCapture))
	if ok == 0 {
		return fmt.Errorf("SetWindowDisplayAffinity: %w", winprim.ErrnoResult(callErr))
	}
	return nil
}

// WindowCaptureProtected reports whether hwnd enforces WDA_EXCLUDEFROMCAPTURE.
func WindowCaptureProtected(hwnd uintptr) (bool, error) {
	if hwnd == 0 {
		return false, nil
	}
	var affinity uint32
	ok, _, callErr := procGetWindowDisplayAffinity.Call(hwnd, uintptr(unsafe.Pointer(&affinity)))
	if ok == 0 {
		return false, fmt.Errorf("GetWindowDisplayAffinity: %w", winprim.ErrnoResult(callErr))
	}
	_ = syscall.Errno(0)
	return affinity == wdaExcludeFromCapture, nil
}
