// STATUS: PLATIN VGT SUPREME
//go:build !windows

package styx

import (
	"context"
	"errors"
	"net/netip"
)

type EnforceConfig struct {
	BlockPrefixes  []netip.Prefix
	PermitAppPaths []string
	BlockAppPaths  []string
}

type EnforceState struct {
	Active      bool
	FilterCount int
	LastError   string
}

type Enforcer interface {
	Sync(ctx context.Context, cfg EnforceConfig) (EnforceState, error)
	Close() error
	State() EnforceState
}

type unsupportedStyxEnforcer struct{}

func NewEnforcer() Enforcer {
	return unsupportedStyxEnforcer{}
}

func (unsupportedStyxEnforcer) Sync(context.Context, EnforceConfig) (EnforceState, error) {
	msg := "Windows Filtering Platform enforcement is only available on Windows"
	return EnforceState{LastError: msg}, errors.New(msg)
}

func (unsupportedStyxEnforcer) Close() error { return nil }

func (unsupportedStyxEnforcer) State() EnforceState { return EnforceState{} }

func IsSignedTrustedBinary(string) bool { return false }
