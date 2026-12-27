// STATUS: DIAMANT VGT SUPREME
//go:build !windows

package mhx

import "net/netip"

func newKineticWFPSyncer() kineticWFPSyncer { return nil }

func activeManagementPeers() map[netip.Addr]struct{} { return nil }
