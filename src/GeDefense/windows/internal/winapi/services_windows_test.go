// STATUS: PLATIN VGT SUPREME
//go:build windows

package winapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestQueryServiceReportsMeasuredDefenderState(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	snapshot, err := QueryService(ctx, "WinDefend")
	if err != nil {
		t.Fatalf("QueryService(WinDefend) error = %v", err)
	}
	if !snapshot.Present {
		t.Skip("WinDefend is not installed on this host")
	}
	if !snapshot.StatusKnown {
		t.Fatal("present service must have a measured status")
	}
	if snapshot.State < ServiceStateStopped || snapshot.State > ServiceStatePaused {
		t.Fatalf("service state %d is outside the documented range", snapshot.State)
	}
	if !snapshot.Running() {
		t.Logf("WinDefend is installed but not running (state=%d)", snapshot.State)
	}
	if snapshot.StartTypeKnown && snapshot.StartType > ServiceStartDisabled {
		t.Fatalf("service start type %d is outside the documented range", snapshot.StartType)
	}
}

func TestQueryServiceMissingServiceIsMeasuredNotAnError(t *testing.T) {
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatalf("generate service name: %v", err)
	}
	name := "VgtAuditMissing-" + hex.EncodeToString(suffix)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	snapshot, err := QueryService(ctx, name)
	if err != nil {
		t.Fatalf("QueryService(missing) error = %v", err)
	}
	if snapshot.Present || snapshot.StatusKnown || snapshot.StartTypeKnown {
		t.Fatalf("missing service reported as measured: %+v", snapshot)
	}
}

func TestQueryServiceRejectsInvalidNames(t *testing.T) {
	cases := []string{
		"",
		"bad name ",
		" name",
		"bad\tname",
		"bad\x00name",
		`bad\name`,
		"bad/name",
		strings.Repeat("A", serviceSnapshotMaxNameChars+1),
	}
	for _, name := range cases {
		if _, err := QueryService(context.Background(), name); err == nil {
			t.Fatalf("QueryService(%q) accepted an invalid service name", name)
		} else if !errors.Is(err, ErrServiceQueryRejected) {
			t.Fatalf("QueryService(%q) error = %v, want ErrServiceQueryRejected", name, err)
		}
	}
	if _, err := QueryService(nil, "WinDefend"); err == nil {
		t.Fatal("nil context must be rejected")
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := QueryService(cancelled, "WinDefend"); err == nil {
		t.Fatal("cancelled context must abort the service query")
	}
}

func TestQueryServiceConcurrentReadsAreRaceFree(t *testing.T) {
	var wait sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for iteration := 0; iteration < 4; iteration++ {
				snapshot, err := QueryService(context.Background(), "WinDefend")
				if err != nil {
					t.Errorf("concurrent QueryService error = %v", err)
					return
				}
				if snapshot.Present && !snapshot.StatusKnown {
					t.Error("present service without measured status")
					return
				}
			}
		}()
	}
	wait.Wait()
}
