// STATUS: DIAMANT VGT SUPREME
//go:build windows

package window

import "syscall"

var user32 = syscall.NewLazyDLL("user32.dll")
