// STATUS: DIAMANT VGT SUPREME
//go:build windows

package mhx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/windows/internal/winapi"
)

const (
	scriptBlockInitialBackoff = 2 * time.Second
	scriptBlockMaximumBackoff = 30 * time.Second
)

type scriptBlockWatcher struct{}

// Run subscribes natively via wevtapi to Microsoft-Windows-PowerShell/Operational
// EventID 4104 (ScriptBlock Logging) so stdin, fileless and in-memory
// PowerShell payloads invisible to Security 4688 are inspected in real time.
func (scriptBlockWatcher) Run(ctx context.Context, output chan<- scriptBlockEvent, faults chan<- error) {
	var cursor int64
	superviseSensor(ctx, "powershell scriptblock telemetry", func(attempt context.Context) error {
		return runScriptBlockEventLog(attempt, &cursor, output, faults, winapi.StreamEventLog)
	}, faults, scriptBlockInitialBackoff, scriptBlockMaximumBackoff)
}

func runScriptBlockEventLog(
	ctx context.Context,
	cursor *int64,
	output chan<- scriptBlockEvent,
	faults chan<- error,
	stream processEventLogStream,
) error {
	if ctx == nil || cursor == nil || output == nil || stream == nil {
		return errors.New("scriptblock telemetry configuration rejected")
	}
	startAfter := *cursor
	xpath, err := winapi.EventLogXPath([]int{powerShellScriptBlockEventID}, startAfter)
	if err != nil {
		return fmt.Errorf("scriptblock query rejected: %w", err)
	}
	records, failures, err := stream(ctx, powerShellOperationalChannel, xpath, startAfter)
	if err != nil {
		return fmt.Errorf("scriptblock subscription unavailable: %w", err)
	}
	if records == nil {
		return errors.New("scriptblock subscription returned no records")
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case streamErr, ok := <-failures:
			if !ok {
				failures = nil
				continue
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if streamErr == nil {
				streamErr = errors.New("scriptblock telemetry stream failed")
			}
			return streamErr
		case record, ok := <-records:
			if !ok {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if streamErr := drainProcessStreamFailure(failures); streamErr != nil {
					return streamErr
				}
				return errors.New("scriptblock event stream ended unexpectedly")
			}
			if record.RecordID <= 0 {
				deliverFault(faults, errors.New("scriptblock record id rejected"))
				continue
			}
			ev, parsedID, parseErr := parsePowerShellScriptBlockEvent(record.XML)
			if parseErr == nil && parsedID == record.RecordID {
				select {
				case output <- ev:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			if record.RecordID > *cursor {
				*cursor = record.RecordID
			}
		}
	}
}

// terminateScriptBlockHost enforces strict PID-reuse and image-identity guards
// before terminating a PowerShell host that emitted a malicious ScriptBlock.
func terminateScriptBlockHost(ev scriptBlockEvent) error {
	if ev.PID <= 4 || ev.PID == uint32(os.Getpid()) || isTrackedChild(ev.PID) {
		return errors.New("self-protection: scriptblock termination rejected")
	}
	if ev.ScriptPath != "" && isGeDefenseBinary(ev.ScriptPath) {
		return errors.New("self-protection: GeDefense script path rejected")
	}
	identity, err := winapi.OpenProcessIdentity(ev.PID, true)
	if err != nil {
		return fmt.Errorf("open scriptblock host pid %d: %w", ev.PID, err)
	}
	defer func() { _ = identity.Close() }()
	if identity.CreationUnixNano <= 0 || strings.TrimSpace(identity.ImagePath) == "" {
		return errors.New("scriptblock host identity incomplete")
	}
	// Anti-PID-reuse boundary: the live process must have existed at or before
	// the event timestamp (+2s clock tolerance).
	if identity.CreationUnixNano > ev.TimestampUTC.Add(2*time.Second).UnixNano() {
		return errors.New("scriptblock host PID reused after event")
	}
	if !isAllowedPowerShellHostImage(identity.ImagePath) {
		return fmt.Errorf("scriptblock host image %s rejected", filepath.Base(identity.ImagePath))
	}
	if IsProtectedOSProcess("", identity.ImagePath) || isGeDefenseBinary(identity.ImagePath) {
		return errors.New("protected scriptblock host rejected")
	}
	return identity.Terminate(0xC0000420)
}

func isAllowedAMSIHostImage(imagePath string) bool {
	if isAllowedPowerShellHostImage(imagePath) {
		return true
	}
	switch strings.ToLower(filepath.Base(strings.TrimSpace(imagePath))) {
	case "cscript.exe", "wscript.exe", "mshta.exe":
		return true
	default:
		return false
	}
}

// terminateAMSIHost enforces strict PID-reuse, self-protection, and script-host
// allowlist guards before terminating a script host caught in a critical AMSI
// tamper, memory-injection, credential-dump, or Killerdom block.
func terminateAMSIHost(pid uint32, observedUTC time.Time) error {
	if pid <= 4 || pid == uint32(os.Getpid()) || isTrackedChild(pid) {
		return errors.New("self-protection: AMSI host termination rejected")
	}
	identity, err := winapi.OpenProcessIdentity(pid, true)
	if err != nil {
		return fmt.Errorf("open amsi host pid %d: %w", pid, err)
	}
	defer func() { _ = identity.Close() }()
	if identity.CreationUnixNano <= 0 || strings.TrimSpace(identity.ImagePath) == "" {
		return errors.New("amsi host identity incomplete")
	}
	if !observedUTC.IsZero() && identity.CreationUnixNano > observedUTC.Add(2*time.Second).UnixNano() {
		return errors.New("amsi host PID reused after event")
	}
	if !isAllowedAMSIHostImage(identity.ImagePath) {
		return fmt.Errorf("amsi host image %s rejected", filepath.Base(identity.ImagePath))
	}
	if IsProtectedOSProcess("", identity.ImagePath) || isGeDefenseBinary(identity.ImagePath) {
		return errors.New("protected amsi host rejected")
	}
	return identity.Terminate(0xC0000420)
}
