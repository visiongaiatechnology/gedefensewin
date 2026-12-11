// STATUS: DIAMANT VGT SUPREME
//go:build !windows

package mhx

import (
	"context"
	"errors"
)

// Native application-allow reconciliation is a Windows firewall primitive. On
// every other platform the periodic verification reports an honest
// unavailability instead of silently pretending the allow list is enforced.
func (e *Engine) syncApplicationAllowPolicy(ctx context.Context) (ApplicationAllowResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return ApplicationAllowResult{}, ctx.Err()
	}
	return ApplicationAllowResult{}, errors.New("MHX application allow native policy is unsupported on this platform")
}

func (e *Engine) listApplicationAllowPolicy(ctx context.Context) ([]ApplicationAllow, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, errors.New("MHX application allow native policy is unsupported on this platform")
}
