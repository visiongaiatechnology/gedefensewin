// STATUS: DIAMANT VGT SUPREME
//go:build windows

package firewall

import (
	"syscall"
	"unsafe"
)

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	var n int
	for *(*uint16)(unsafe.Add(unsafe.Pointer(p), n*2)) != 0 {
		n++
		if n > 1<<20 {
			break
		}
	}
	return syscall.UTF16ToString(unsafe.Slice(p, n))
}