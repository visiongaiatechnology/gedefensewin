// STATUS: PLATIN VGT SUPREME
//go:build !windows

package kernel

import "context"

// Capability is the non-Windows stub of the VgtShield probe. The kernel
// component only exists on Windows, so the honest answer is USER_MODE_ONLY.
func Capability(ctx context.Context) (Posture, error) {
	if ctx == nil {
		return UserModeOnly(ReasonDriverAbsent), ErrContextRequired
	}
	if err := ctx.Err(); err != nil {
		return UserModeOnly(ReasonContextCancelled), err
	}
	return UserModeOnly(ReasonDriverAbsent), nil
}
