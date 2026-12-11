// STATUS: PLATIN VGT SUPREME
package kernel

import (
	"errors"
	"fmt"
)

// Mode is the verified enforcement mode reported to GIEF/Witness/UI.
type Mode string

const (
	// ModeUserModeOnly means no verified kernel enforcement. This is the
	// default and the safe fallback whenever the driver is absent or unproven.
	ModeUserModeOnly Mode = "USER_MODE_ONLY"
	// ModeKernelSynchronous means the driver answered the status protocol and
	// reported an active, enforcing boot state.
	ModeKernelSynchronous Mode = "KERNEL_SYNCHRONOUS"
	// ModeKernelPassiveBypass means the driver is loaded but the boot circuit
	// breaker engaged; it performs no blocking callouts. It is never reported as
	// synchronous enforcement.
	ModeKernelPassiveBypass Mode = "KERNEL_PASSIVE_BYPASS"
)

// Bounded reason vocabulary for the user-mode abstraction. Reasons are
// operator-facing, contain no paths/handles and are never credentials.
const (
	ReasonDriverAbsent     = "driver_absent"
	ReasonStatusUnreadable = "status_unreadable"
	ReasonProtocolMismatch = "protocol_mismatch"
	ReasonProtocolInvalid  = "protocol_invalid"
	ReasonBootBypass       = "boot_circuit_breaker"
	ReasonNotEnforcing     = "driver_not_enforcing"
	ReasonContextCancelled = "context_cancelled"
)

var (
	// ErrContextRequired is returned when Capability is called without a
	// context; a nil context is never acceptable.
	ErrContextRequired = errors.New("kernel: context is required")
	// ErrDriverUnavailable is reported when the device object cannot be opened.
	ErrDriverUnavailable = errors.New("kernel: VgtShield.sys is not loaded or not reachable")
	// ErrProtocolMismatch is returned when the driver protocol version differs.
	ErrProtocolMismatch = errors.New("kernel: VgtShield protocol version mismatch")
	// ErrInvalidRequest is returned for locally invalid protocol requests.
	ErrInvalidRequest = errors.New("kernel: invalid IOCTL request")
	// ErrInvalidPayload is returned when a driver payload violates its bounds.
	ErrInvalidPayload = errors.New("kernel: invalid IOCTL payload")
)

// Capability is the honest, verified kernel enforcement posture.
type Posture struct {
	Mode               Mode      `json:"mode"`
	DriverLoaded       bool      `json:"driverLoaded"`
	CommunicationReady bool      `json:"communicationReady"`
	ProtocolVersion    uint32    `json:"protocolVersion"`
	BootState          BootState `json:"bootState"`
	Reason             string    `json:"reason,omitempty"`
}

// Active reports whether synchronous kernel enforcement is verified.
func (c Posture) Active() bool {
	return c.Mode == ModeKernelSynchronous && c.CommunicationReady
}

// Enforcing reports whether the verified mode performs blocking callouts.
func (c Posture) Enforcing() bool {
	return c.Active()
}

// UserModeOnly returns the safe default capability with a bounded reason.
func UserModeOnly(reason string) Posture {
	if reason == "" {
		reason = ReasonDriverAbsent
	}
	return Posture{Mode: ModeUserModeOnly, Reason: reason}
}

// FromStatus maps one verified protocol status response onto a capability. An
// active-but-not-enforcing or passive-bypass driver is never reported as
// synchronous: the boot circuit breaker must remain visible to every consumer.
func FromStatus(status StatusResponse) Posture {
	cap := Posture{
		DriverLoaded:       true,
		CommunicationReady: true,
		ProtocolVersion:    status.ProtocolVersion,
		BootState:          BootState(status.BootState),
	}
	if status.ProtocolVersion != ProtocolVersion {
		cap.Mode = ModeUserModeOnly
		cap.CommunicationReady = false
		cap.Reason = ReasonProtocolMismatch
		return cap
	}
	switch BootState(status.BootState) {
	case BootStateActive:
		if status.Enforcing != 1 {
			cap.Mode = ModeKernelPassiveBypass
			cap.Reason = ReasonNotEnforcing
			return cap
		}
		cap.Mode = ModeKernelSynchronous
		cap.Reason = ""
	case BootStatePassiveBypass:
		cap.Mode = ModeKernelPassiveBypass
		cap.Reason = ReasonBootBypass
	case BootStateUninitialized:
		cap.Mode = ModeKernelPassiveBypass
		cap.Reason = ReasonNotEnforcing
	default:
		cap.Mode = ModeUserModeOnly
		cap.CommunicationReady = false
		cap.Reason = ReasonProtocolInvalid
	}
	return cap
}

// ValidateStatusResponse enforces the protocol bounds of a status payload.
func ValidateStatusResponse(status StatusResponse) error {
	if status.ProtocolVersion != ProtocolVersion {
		return fmt.Errorf("%w: driver=%d user=%d", ErrProtocolMismatch, status.ProtocolVersion, ProtocolVersion)
	}
	switch BootState(status.BootState) {
	case BootStateActive, BootStatePassiveBypass, BootStateUninitialized:
	default:
		return fmt.Errorf("%w: unknown boot state %d", ErrInvalidPayload, status.BootState)
	}
	if status.Enforcing > 1 {
		return fmt.Errorf("%w: enforcing flag %d", ErrInvalidPayload, status.Enforcing)
	}
	return nil
}
