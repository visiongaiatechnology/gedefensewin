// STATUS: PLATIN VGT SUPREME
//go:build windows

package winapi

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// Service control manager access rights and SCM return codes used by the
// read-only posture audit. No SERVICE_CHANGE_CONFIG / SERVICE_START right is
// requested: the wrapper cannot mutate a service even by accident.
const (
	serviceSnapshotManagerConnect uint32 = 0x0001
	serviceSnapshotQueryConfig    uint32 = 0x0001
	serviceSnapshotQueryStatus    uint32 = 0x0004
	serviceSnapshotStatusProcess  uint32 = 0
	serviceSnapshotMissingCode    uint32 = 1060
	serviceSnapshotBufferCode     uint32 = 122
	serviceSnapshotMaxNameChars   int    = 256
	maxServiceConfigBytes         int    = 64 << 10
	serviceStatusProcessBytes     int    = 36
)

// Windows SERVICE_STATUS.dwCurrentState values.
const (
	ServiceStateStopped         uint32 = 1
	ServiceStateStartPending    uint32 = 2
	ServiceStateStopPending     uint32 = 3
	ServiceStateRunning         uint32 = 4
	ServiceStateContinuePending uint32 = 5
	ServiceStatePausePending    uint32 = 6
	ServiceStatePaused          uint32 = 7
)

// Windows SERVICE_CONFIG.dwStartType values.
const (
	ServiceStartBoot     uint32 = 0
	ServiceStartSystem   uint32 = 1
	ServiceStartAuto     uint32 = 2
	ServiceStartManual   uint32 = 3
	ServiceStartDisabled uint32 = 4
)

// ErrServiceQueryRejected is returned when a service snapshot violates a type,
// size or encoding contract. Missing services are not an error: they are
// reported through ServiceSnapshot.Present.
var ErrServiceQueryRejected = errors.New("service query rejected")

var (
	advapi32ServicesDLL      = syscall.NewLazyDLL("advapi32.dll")
	procOpenSCManagerW       = advapi32ServicesDLL.NewProc("OpenSCManagerW")
	procOpenServiceW         = advapi32ServicesDLL.NewProc("OpenServiceW")
	procQueryServiceStatusEx = advapi32ServicesDLL.NewProc("QueryServiceStatusEx")
	procQueryServiceConfigW  = advapi32ServicesDLL.NewProc("QueryServiceConfigW")
	procCloseServiceHandle   = advapi32ServicesDLL.NewProc("CloseServiceHandle")
)

// ServiceSnapshot is a bounded, read-only SCM observation. StatusKnown and
// StartTypeKnown distinguish "measured false" from "not readable", so callers
// never have to invent a state.
type ServiceSnapshot struct {
	Name           string
	Present        bool
	State          uint32
	ProcessID      uint32
	StartType      uint32
	StatusKnown    bool
	StartTypeKnown bool
}

// Running reports whether the service was measured in the running state.
func (snapshot ServiceSnapshot) Running() bool {
	return snapshot.StatusKnown && snapshot.State == ServiceStateRunning
}

// Disabled reports whether the service start type was measured as disabled.
func (snapshot ServiceSnapshot) Disabled() bool {
	return snapshot.StartTypeKnown && snapshot.StartType == ServiceStartDisabled
}

// QueryService reads the current state and start type of a single service. A
// missing service yields Present=false and a nil error because absence is a
// measured fact, not a failure. Access or transport failures are returned and
// honour context cancellation between SCM calls.
func QueryService(ctx context.Context, name string) (ServiceSnapshot, error) {
	snapshot := ServiceSnapshot{Name: name}
	if ctx == nil {
		return snapshot, errors.New("service query context required")
	}
	if err := ctx.Err(); err != nil {
		return snapshot, fmt.Errorf("service query cancelled: %w", err)
	}
	if err := validateServiceName(name); err != nil {
		return snapshot, err
	}
	return queryServiceContext(ctx, snapshot)
}

func queryServiceContext(ctx context.Context, snapshot ServiceSnapshot) (result ServiceSnapshot, err error) {
	manager, err := openSCManager()
	if err != nil {
		return result, err
	}
	defer func() {
		if closeErr := closeServiceHandle(manager); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	if err := ctx.Err(); err != nil {
		return result, fmt.Errorf("service query cancelled: %w", err)
	}
	service, openErr := openService(manager, snapshot.Name, serviceSnapshotQueryStatus|serviceSnapshotQueryConfig)
	startTypeReadable := openErr == nil
	if openErr != nil && errors.Is(openErr, syscall.Errno(5)) {
		// Least-privilege fallback: a host policy may deny config reads while
		// still allowing status reads. Record the measurement gap instead of
		// failing the whole audit.
		service, openErr = openService(manager, snapshot.Name, serviceSnapshotQueryStatus)
		startTypeReadable = false
	}
	if openErr != nil {
		if errors.Is(openErr, syscall.Errno(serviceSnapshotMissingCode)) {
			result = snapshot
			result.Present = false
			return result, nil
		}
		return result, openErr
	}
	defer func() {
		if closeErr := closeServiceHandle(service); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	state, processID, statusErr := queryServiceStatusProcess(service)
	if statusErr != nil {
		return result, statusErr
	}
	result = snapshot
	result.Present = true
	result.State = state
	result.ProcessID = processID
	result.StatusKnown = true
	if startTypeReadable {
		startType, configErr := queryServiceStartType(service)
		if configErr != nil {
			return result, configErr
		}
		result.StartType = startType
		result.StartTypeKnown = true
	}
	return result, nil
}

func validateServiceName(name string) error {
	if len(name) == 0 || len(name) > serviceSnapshotMaxNameChars {
		return fmt.Errorf("%w: service name length rejected", ErrServiceQueryRejected)
	}
	for _, character := range name {
		if character < 0x20 || character == 0x7f || character == '\\' || character == '/' {
			return fmt.Errorf("%w: service name characters rejected", ErrServiceQueryRejected)
		}
	}
	if strings.TrimSpace(name) != name {
		return fmt.Errorf("%w: service name padding rejected", ErrServiceQueryRejected)
	}
	return nil
}

func openSCManager() (syscall.Handle, error) {
	result, _, callErr := procOpenSCManagerW.Call(0, 0, uintptr(serviceSnapshotManagerConnect))
	if result == 0 {
		return 0, fmt.Errorf("OpenSCManagerW: %w", operationError("OpenSCManagerW", callErr))
	}
	return syscall.Handle(result), nil
}

func openService(manager syscall.Handle, name string, access uint32) (syscall.Handle, error) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, fmt.Errorf("%w: service name encoding", ErrServiceQueryRejected)
	}
	result, _, callErr := procOpenServiceW.Call(uintptr(manager), uintptr(unsafe.Pointer(namePtr)), uintptr(access))
	runtime.KeepAlive(namePtr)
	if result == 0 {
		return 0, fmt.Errorf("OpenServiceW: %w", operationError("OpenServiceW", callErr))
	}
	return syscall.Handle(result), nil
}

func closeServiceHandle(handle syscall.Handle) error {
	if handle == 0 {
		return nil
	}
	result, _, callErr := procCloseServiceHandle.Call(uintptr(handle))
	if result == 0 {
		return fmt.Errorf("CloseServiceHandle: %w", operationError("CloseServiceHandle", callErr))
	}
	return nil
}

func operationError(operation string, callErr error) error {
	if err := errnoResult(callErr); err != nil {
		return err
	}
	return errors.New(operation + " failed")
}

func queryServiceStatusProcess(service syscall.Handle) (uint32, uint32, error) {
	var buffer [serviceStatusProcessBytes]byte
	var needed uint32
	result, _, callErr := procQueryServiceStatusEx.Call(
		uintptr(service),
		uintptr(serviceSnapshotStatusProcess),
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(len(buffer)),
		uintptr(unsafe.Pointer(&needed)),
	)
	if result == 0 {
		return 0, 0, fmt.Errorf("QueryServiceStatusEx: %w", operationError("QueryServiceStatusEx", callErr))
	}
	if needed > uint32(len(buffer)) {
		return 0, 0, fmt.Errorf("%w: QueryServiceStatusEx exceeded buffer", ErrServiceQueryRejected)
	}
	state := binary.LittleEndian.Uint32(buffer[4:8])
	if state < ServiceStateStopped || state > ServiceStatePaused {
		return 0, 0, fmt.Errorf("%w: unknown service state %d", ErrServiceQueryRejected, state)
	}
	processID := binary.LittleEndian.Uint32(buffer[28:32])
	return state, processID, nil
}

func queryServiceStartType(service syscall.Handle) (uint32, error) {
	var needed uint32
	result, _, callErr := procQueryServiceConfigW.Call(uintptr(service), 0, 0, uintptr(unsafe.Pointer(&needed)))
	if result == 0 {
		err := errnoResult(callErr)
		if err == nil || !errors.Is(err, syscall.Errno(serviceSnapshotBufferCode)) {
			return 0, fmt.Errorf("QueryServiceConfigW(size): %w", operationError("QueryServiceConfigW", callErr))
		}
	}
	if needed < 12 || int(needed) > maxServiceConfigBytes {
		return 0, fmt.Errorf("%w: QueryServiceConfigW size %d out of bounds", ErrServiceQueryRejected, needed)
	}
	buffer := make([]byte, int(needed))
	var written uint32
	result, _, callErr = procQueryServiceConfigW.Call(
		uintptr(service),
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(len(buffer)),
		uintptr(unsafe.Pointer(&written)),
	)
	runtime.KeepAlive(buffer)
	if result == 0 {
		return 0, fmt.Errorf("QueryServiceConfigW: %w", operationError("QueryServiceConfigW", callErr))
	}
	if written > needed || int(written) > len(buffer) {
		return 0, fmt.Errorf("%w: QueryServiceConfigW size changed during read", ErrServiceQueryRejected)
	}
	startType := binary.LittleEndian.Uint32(buffer[4:8])
	if startType > ServiceStartDisabled {
		return 0, fmt.Errorf("%w: unknown service start type %d", ErrServiceQueryRejected, startType)
	}
	return startType, nil
}
