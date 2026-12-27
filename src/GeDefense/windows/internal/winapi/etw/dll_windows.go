// STATUS: DIAMANT VGT SUPREME
//go:build windows

package etw

import "syscall"

var advapi32 = syscall.NewLazyDLL("advapi32.dll")

const ErrorAlreadyExists syscall.Errno = 183
