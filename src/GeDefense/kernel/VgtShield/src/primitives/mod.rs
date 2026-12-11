// STATUS: PLATIN VGT SUPREME
//! The three defensive kernel primitives.
//!
//! Registration is all-or-nothing: a partially registered gate set could block
//! I/O without the object protection (or vice versa) and must never be reported
//! as enforcing. The rollback path is exercised by Driver Verifier FMEA.

pub mod minifilter;
pub mod object;
pub mod process;

/// Registers all three primitives. Returns `true` only when all succeeded.
///
/// # Safety
/// Must be called once from DriverEntry at PASSIVE_LEVEL.
pub unsafe fn register_all() -> bool {
    // SAFETY: PASSIVE_LEVEL DriverEntry context; each module validates its own
    // prerequisites and returns an honest bool.
    unsafe {
        if !process::register() {
            return false;
        }
        if !minifilter::register() {
            process::unregister();
            return false;
        }
        if !object::register() {
            minifilter::unregister();
            process::unregister();
            return false;
        }
    }
    true
}

/// Unregisters every primitive idempotently.
///
/// # Safety
/// Must be called once from DriverUnload at PASSIVE_LEVEL after the I/O manager
/// drained outstanding requests.
pub unsafe fn unregister_all() {
    // SAFETY: contract above; each unregister is idempotent.
    unsafe {
        object::unregister();
        minifilter::unregister();
        process::unregister();
    }
}
