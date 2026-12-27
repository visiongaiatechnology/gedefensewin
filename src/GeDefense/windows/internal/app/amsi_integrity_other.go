// STATUS: DIAMANT VGT SUPREME
//go:build !windows

package app

import "github.com/visiongaiatechnology/gedefense/windows/internal/evidence"

type amsiIntegrityReport struct {
	Path         string
	SHA256       string
	PinnedSHA256 string
	DACLOk       bool
	Status       string
	Detail       string
}

func verifyAMSIProviderIntegrity(_ string, _ *evidence.Ledger) amsiIntegrityReport {
	return amsiIntegrityReport{Status: "unsupported"}
}
