// STATUS: DIAMANT VGT SUPREME
//go:build !windows

package mhx

import (
	"context"
	"errors"
	"time"
)

// Native mode/app-control read-back is a Windows-only primitive. On every other
// platform the reconciliation falls through to the signed transaction path
// instead of pretending the native check succeeded.
func (e *Engine) verifyNativeProtectionState(ctx context.Context, mode string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.New("MHX native protection state verification is unsupported on this platform")
}

func (e *Engine) nativeAppControlStatus(ctx context.Context) (AppControlResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return AppControlResult{}, ctx.Err()
	}
	return AppControlResult{TimestampUTC: time.Now().UTC().Format(time.RFC3339Nano), State: "ABSENT"}, errors.New("MHX native app control status is unsupported on this platform")
}

func verifyNativeThreatIntelFirewall(_ context.Context, _ string) (int, bool) {
	return 0, false
}
