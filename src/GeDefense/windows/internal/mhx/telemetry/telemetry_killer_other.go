// STATUS: DIAMANT VGT SUPREME
//go:build !windows

package telemetry

import "errors"

func IsTelemetryProcess(imagePath string) bool {
	return false
}

func applyGhostModeHostsSinkhole(enable bool) error {
	return errors.New("ghost mode requires Windows")
}
