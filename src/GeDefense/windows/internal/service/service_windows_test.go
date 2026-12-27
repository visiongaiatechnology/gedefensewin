// STATUS: DIAMANT VGT SUPREME
//go:build windows

package service

import "testing"

func TestRunRejectsInvalidConfig(t *testing.T) {
	if err := Run("GeDefenseTest", nil); err == nil {
		t.Fatalf("expected error for nil runner")
	}
	if err := RunWithReady("", func(_ <-chan struct{}, _ func()) error { return nil }); err == nil {
		t.Fatalf("expected error for empty service name")
	}
	if err := RunWithReady("GeDefenseTest", nil); err == nil {
		t.Fatalf("expected error for nil ReadyRunner")
	}
}
