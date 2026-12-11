// STATUS: PLATIN VGT SUPREME
//go:build !windows

package hardening

import (
	"context"
	"errors"
)

// errNativeAuditUnsupported is returned on platforms without Windows registry,
// SCM or Defender management interfaces. Callers receive an honest error
// instead of a fabricated "everything healthy" result.
var errNativeAuditUnsupported = errors.New("native hardening audit unsupported on this platform")

func nativeAudit(context.Context) (Result, error) {
	return Result{}, errNativeAuditUnsupported
}
