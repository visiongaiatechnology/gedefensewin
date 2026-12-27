// STATUS: PLATIN VGT SUPREME
//go:build windows

package styx

import (
	"context"
	"net/netip"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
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

type winapiStyxEnforcer struct {
	engine *winapi.WFPEngine
}

func NewEnforcer() Enforcer {
	return &winapiStyxEnforcer{engine: winapi.NewWFPEngine()}
}

func (e *winapiStyxEnforcer) Sync(ctx context.Context, cfg EnforceConfig) (EnforceState, error) {
	status, err := e.engine.SyncPolicy(ctx, winapi.WFPConfig{
		DryRun:             false,
		BlockMetadata:      true,
		PermitAppPaths:     cfg.PermitAppPaths,
		BlockAppPaths:      cfg.BlockAppPaths,
		ExtraBlockPrefixes: cfg.BlockPrefixes,
	})
	return EnforceState{
		Active:      status.Active,
		FilterCount: len(status.FilterIDs),
		LastError:   status.LastError,
	}, err
}

func (e *winapiStyxEnforcer) Close() error {
	return e.engine.Close()
}

func (e *winapiStyxEnforcer) State() EnforceState {
	status := e.engine.Status()
	return EnforceState{
		Active:      status.Active,
		FilterCount: len(status.FilterIDs),
		LastError:   status.LastError,
	}
}
