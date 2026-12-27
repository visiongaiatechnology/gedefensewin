// STATUS: DIAMANT VGT SUPREME
//go:build !windows

package mhx

import (
	"context"
	"errors"
	"time"
)

type scriptBlockWatcher struct{}

func (scriptBlockWatcher) Run(_ context.Context, _ chan<- scriptBlockEvent, _ chan<- error) {}

func terminateScriptBlockHost(_ scriptBlockEvent) error {
	return errors.New("scriptblock termination unsupported on non-windows")
}

func terminateAMSIHost(_ uint32, _ time.Time) error {
	return errors.New("amsi host termination unsupported on non-windows")
}
