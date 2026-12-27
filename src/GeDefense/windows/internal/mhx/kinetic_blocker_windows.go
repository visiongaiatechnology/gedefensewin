// STATUS: DIAMANT VGT SUPREME
//go:build windows

package mhx

import (
	"context"
	"net/netip"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

type winapiKineticWFP struct {
	engine *winapi.WFPEngine
}

func newKineticWFPSyncer() kineticWFPSyncer {
	return &winapiKineticWFP{
		engine: winapi.NewWFPEngineWithSublayer(
			winapi.GUIDGeDefenseKineticWFPSublayer,
			"GeDefense Kinetic Inbound Sublayer",
			"Dynamic inbound port-scan and burst enforcement sublayer",
			0x7FFE,
		),
	}
}

func (w *winapiKineticWFP) SyncInboundBlocks(ctx context.Context, prefixes []netip.Prefix) (int, error) {
	status, err := w.engine.SyncPolicy(ctx, winapi.WFPConfig{
		DryRun:               false,
		InboundBlockPrefixes: prefixes,
	})
	return len(status.FilterIDs), err
}

func (w *winapiKineticWFP) Close() error {
	return w.engine.Close()
}

// activeManagementPeers snapshots remote IPs currently connected to sensitive
// local management ports (SSH 22, RDP 3389, GeDefense UI 17831) so Kinetic
// can never lock an operator out of an active remote session.
func activeManagementPeers() map[netip.Addr]struct{} {
	peers := make(map[netip.Addr]struct{}, 8)
	conns, err := winapi.TCPConnections()
	if err != nil {
		return peers
	}
	for _, c := range conns {
		if c.LocalPort == 22 || c.LocalPort == 3389 || c.LocalPort == 17831 {
			if c.RemoteAddr.IsValid() {
				peers[c.RemoteAddr.Unmap()] = struct{}{}
			}
		}
	}
	return peers
}
