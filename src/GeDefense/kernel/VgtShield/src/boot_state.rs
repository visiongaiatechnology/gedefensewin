// STATUS: PLATIN VGT SUPREME
//! Anti-brick boot circuit breaker (pure decision logic, no FFI).
//!
//! The same state machine is mirrored in Go (`internal/kernel/bootstate.go`) so
//! the user-mode daemon can derive the expected mode and the protocol tests can
//! pin numeric values on both sides.

use crate::config::{HEALTHY_BOOT_WINDOW_100NS, MAX_BOOT_ATTEMPTS, PROTOCOL_VERSION};

/// Persisted boot marker.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum BootMarker {
    Uninitialized = 0,
    Active = 1,
    PassiveBypass = 2,
    Dirty = 3,
    Healthy = 4,
}

impl BootMarker {
    /// Parses a stored DWORD; unknown values are rejected, never guessed.
    pub fn from_u32(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::Uninitialized),
            1 => Some(Self::Active),
            2 => Some(Self::PassiveBypass),
            3 => Some(Self::Dirty),
            4 => Some(Self::Healthy),
            _ => None,
        }
    }

    pub fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Mode decision for this driver load.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BootDecision {
    /// Marker state untrustworthy: load passive and report degraded.
    Refuse,
    /// Blocking primitives allowed.
    Active,
    /// Load without blocking callouts; anti-brick fallback.
    PassiveBypass,
}

impl BootDecision {
    pub fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    pub fn as_boot_state(self) -> u32 {
        match self {
            Self::Active => BootMarker::Active.as_u32(),
            Self::Refuse | Self::PassiveBypass => BootMarker::PassiveBypass.as_u32(),
        }
    }
}

/// Pure boot decision.
///
/// - Dirty marker (previous boot crashed before the healthy ack) => bypass.
/// - Too many attempts => bypass until an operator resets the marker.
/// - Protocol mismatch / unknown marker => bypass.
/// - Uninitialized, Healthy or Active with a bounded attempt count => active.
pub fn decide_boot_mode(
    previous: BootMarker,
    attempts: u32,
    protocol_version: u32,
) -> BootDecision {
    if protocol_version != PROTOCOL_VERSION {
        return BootDecision::PassiveBypass;
    }
    if attempts >= MAX_BOOT_ATTEMPTS {
        return BootDecision::PassiveBypass;
    }
    match previous {
        BootMarker::Dirty => BootDecision::PassiveBypass,
        BootMarker::Active | BootMarker::Healthy | BootMarker::Uninitialized => {
            BootDecision::Active
        }
        BootMarker::PassiveBypass => BootDecision::PassiveBypass,
    }
}

/// A healthy acknowledgement is only valid for an active decision, after the
/// 60 s stability window and only once per boot.
pub fn healthy_marker_eligible(
    decision: BootDecision,
    boot_started_100ns: i64,
    now_100ns: i64,
    already_acknowledged: bool,
) -> bool {
    if !decision.is_active() || already_acknowledged {
        return false;
    }
    if boot_started_100ns <= 0 || now_100ns <= 0 {
        return false;
    }
    if now_100ns < boot_started_100ns {
        return false;
    }
    now_100ns - boot_started_100ns >= HEALTHY_BOOT_WINDOW_100NS
}

/// Marker that must be persisted at DriverEntry (always Dirty; Healthy is only
/// written by a valid acknowledgement).
pub fn startup_marker() -> BootMarker {
    BootMarker::Dirty
}
