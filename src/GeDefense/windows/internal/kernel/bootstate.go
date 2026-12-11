// STATUS: PLATIN VGT SUPREME
package kernel

import "time"

// Boot circuit breaker constants. They are shared verbatim by VgtShield.sys
// (Rust) and this abstraction; the protocol test pins the numeric values.
const (
	// HealthyBootWindow is how long the system must run stable before the
	// user-mode daemon may acknowledge the boot as healthy and clear the dirty
	// marker. A crash before that window forces PASSIVE_BYPASS on the next boot.
	HealthyBootWindow = 60 * time.Second
	// MaxBootAttempts bounds consecutive unacknowledged boots. Once reached the
	// driver stays in PASSIVE_BYPASS until an operator resets the marker.
	MaxBootAttempts uint32 = 3
)

// BootState is the driver's persisted boot state (shared with Rust).
type BootState uint32

const (
	// BootStateUninitialized means no marker was written yet.
	BootStateUninitialized BootState = 0
	// BootStateActive means the previous boot completed healthy and blocking
	// callouts are allowed.
	BootStateActive BootState = 1
	// BootStatePassiveBypass means the anti-brick circuit breaker engaged; the
	// driver loads but performs no blocking callouts.
	BootStatePassiveBypass BootState = 2
	// BootStateDirty is the persisted crash-visible marker written at boot start.
	BootStateDirty BootState = 3
	// BootStateHealthy is the persisted marker written after a stable boot.
	BootStateHealthy BootState = 4
)

// BootDecision is the pure anti-brick decision for one driver load.
type BootDecision uint32

const (
	// BootDecisionRefuse means the marker state is untrustworthy; load passive.
	BootDecisionRefuse BootDecision = 0
	// BootDecisionActive allows the three blocking primitives.
	BootDecisionActive BootDecision = 1
	// BootDecisionPassiveBypass loads the driver without blocking callouts.
	BootDecisionPassiveBypass BootDecision = 2
)

// String renders the decision for logs and tests.
func (d BootDecision) String() string {
	switch d {
	case BootDecisionActive:
		return "ACTIVE"
	case BootDecisionPassiveBypass:
		return "PASSIVE_BYPASS"
	default:
		return "REFUSE"
	}
}

// BootInput is the complete, bounded input of the pure boot decision. Time is
// supplied by the caller so the decision is deterministic and testable.
type BootInput struct {
	PreviousMarker     BootState
	BootAttempts       uint32
	ProtocolVersion    uint32
	BootStartedAt      time.Time
	Now                time.Time
	HealthyAckReceived bool
}

// DecideBootMode implements the anti-brick boot circuit breaker:
//
//   - dirty marker (previous boot never reached healthy), too many attempts,
//     unknown marker or protocol mismatch => PASSIVE_BYPASS, never a boot loop;
//   - healthy/clean marker with a bounded attempt count => ACTIVE;
//   - uninitialized first boot => ACTIVE (nothing to recover from).
func DecideBootMode(in BootInput) BootDecision {
	if in.ProtocolVersion != ProtocolVersion {
		return BootDecisionPassiveBypass
	}
	if in.BootAttempts >= MaxBootAttempts {
		return BootDecisionPassiveBypass
	}
	switch in.PreviousMarker {
	case BootStateDirty:
		return BootDecisionPassiveBypass
	case BootStateActive, BootStateHealthy, BootStateUninitialized:
		return BootDecisionActive
	default:
		return BootDecisionPassiveBypass
	}
}

// HealthyMarkerEligible reports whether the user-mode daemon may acknowledge
// the current boot as healthy. The acknowledgement is only valid for a decision
// that allowed blocking callouts, after HealthyBootWindow of stable uptime, and
// only once.
func HealthyMarkerEligible(decision BootDecision, bootStartedAt, now time.Time, alreadyAcknowledged bool) bool {
	if decision != BootDecisionActive || alreadyAcknowledged {
		return false
	}
	if bootStartedAt.IsZero() || now.IsZero() || now.Before(bootStartedAt) {
		return false
	}
	return now.Sub(bootStartedAt) >= HealthyBootWindow
}

// NextMarker returns the marker the driver must persist for the next boot. It
// is written at DriverEntry (Dirty) and on a healthy acknowledgement (Healthy).
func NextMarker(current BootState, healthyAcknowledged bool) BootState {
	if healthyAcknowledged {
		return BootStateHealthy
	}
	if current == BootStateUninitialized {
		return BootStateDirty
	}
	return BootStateDirty
}
