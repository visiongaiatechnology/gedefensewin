// STATUS: PLATIN VGT SUPREME
//! VgtShield.sys - VGT GeDefense synchronous kernel enforcement stub.
//!
//! # Safety architecture (five mandatory BSOD-protection principles)
//!
//! 1. Zero parsing in the kernel: no JSON/XML/regex/dynamic strings. Only fixed
//!    size structs, `UNICODE_STRING` comparisons and a bounded hash cache.
//! 2. Anti-brick boot circuit breaker: DriverEntry persists a Dirty marker; the
//!    user-mode daemon acknowledges Healthy after 60 s of stable uptime. A Dirty
//!    marker, too many attempts or a protocol mismatch forces PASSIVE_BYPASS.
//! 3. Exactly three primitives: process creation notify (pre-execution gate),
//!    minifilter (tamper shield + ransomware circuit breaker) and object
//!    callbacks (handle protection). No WFP callout.
//! 4. Bounded bridge: kernel-owned NonPagedPool ring + inverted-call IOCTL with
//!    a hard 20-50 ms timeout and a fail-safe cached verdict.
//! 5. Every fallible path returns `NtStatus`; no `unwrap`, `expect` or `panic!`
//!    exists in the driver. The only `panic` path is the `#[panic_handler]`,
//!    which terminates in a deterministic bug check instead of unwinding.
//!
//! Build status: BLOCKED (no WDK, no approved windows-drivers-rs integration).
//! See docs/KERNEL-VGTSHIELD-DESIGN.md and build.rs.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
#![allow(non_snake_case, non_camel_case_types, dead_code)]

mod boot_marker;
mod boot_state;
mod bridge;
mod config;
mod device;
mod framework;
mod ntstatus;
mod policy_cache;
mod primitives;

use core::panic::PanicInfo;
use framework::{PDRIVER_OBJECT, PUNICODE_STRING};
use ntstatus::NtStatus;

/// Kernel image entry point. The WDM loader calls this once at boot.
///
/// # Safety
/// The WDM loader guarantees a valid `DriverObject` and `RegistryPath` for the
/// lifetime of the call. Both pointers are validated by `device::driver_entry`
/// before any dereference.
#[no_mangle]
pub unsafe extern "system" fn DriverEntry(
    DriverObject: PDRIVER_OBJECT,
    RegistryPath: PUNICODE_STRING,
) -> NtStatus {
    // SAFETY: contract inherited from the WDM loader (see doc comment).
    unsafe { device::driver_entry(DriverObject, RegistryPath) }
}

/// Deterministic kernel failure terminator. Kernel-mode unwinding is forbidden;
/// the handler never returns and never allocates.
#[panic_handler]
fn vgt_shield_panic(_info: &PanicInfo) -> ! {
    // SAFETY: KeBugCheckEx is documented as a no-return routine and accepts
    // plain integer arguments only.
    unsafe {
        framework::KeBugCheckEx(config::BUGCHECK_CODE, 0, 0, 0, 0);
    }
}
