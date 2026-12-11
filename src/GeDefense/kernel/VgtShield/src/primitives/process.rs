// STATUS: PLATIN VGT SUPREME
//! Primitive 1: `PsSetCreateProcessNotifyRoutineEx` synchronous pre-execution
//! gate.
//!
//! Decision rules:
//! - deny verdict in the bounded policy cache => set `CreationStatus` to
//!   `STATUS_ACCESS_DENIED`; the process never starts executing user code.
//! - allow verdict => permit.
//! - cache miss => permit (fail-open) and publish an asynchronous verdict
//!   request over the bounded bridge. The user-mode daemon evaluates and
//!   populates the cache; this residual risk (first execution of an unknown
//!   image is not blocked) is documented in docs/KERNEL-VGTSHIELD-DESIGN.md.
//!
//! The callback runs at PASSIVE_LEVEL, must be fast and must never wait for
//! user mode.

use core::mem::size_of;
use core::ptr::null_mut;
use core::slice;

use crate::config::{MAX_IMAGE_PATH_UTF16_UNITS, PROTOCOL_VERSION};
use crate::device::{self, state_ptr};
use crate::framework::{
    PsGetProcessId, PsSetCreateProcessNotifyRoutineEx, HANDLE, PS_CREATE_NOTIFY_INFO, PVOID,
    UNICODE_STRING,
};
use crate::ntstatus::{nt_error, STATUS_ACCESS_DENIED, STATUS_SUCCESS};

const VERDICT_KIND_PROCESS_CREATE: u32 = 1;

/// Registers the process-creation notification callback.
///
/// # Safety
/// DriverEntry context only; exactly once.
pub unsafe fn register() -> bool {
    // SAFETY: single-threaded DriverEntry; the callback has 'static lifetime.
    unsafe {
        let status = PsSetCreateProcessNotifyRoutineEx(process_notify as usize as PVOID, 0);
        if nt_error(status) {
            return false;
        }
        (*state_ptr()).process_notify_registered = true;
    }
    true
}

/// Unregisters the callback idempotently.
///
/// # Safety
/// DriverUnload context only; the OS waits for in-flight callbacks.
pub unsafe fn unregister() {
    // SAFETY: contract above; removal of an unregistered callback is harmless.
    unsafe {
        let state = &mut *state_ptr();
        if !state.process_notify_registered {
            return;
        }
        let status = PsSetCreateProcessNotifyRoutineEx(process_notify as usize as PVOID, 1);
        if nt_error(status) {
            // Keep the flag: a later DriverUnload retry is the only safe option.
            return;
        }
        state.process_notify_registered = false;
    }
}

unsafe extern "system" fn process_notify(
    _parent_process: PVOID,
    process_id: HANDLE,
    create_info: PVOID,
) {
    if create_info.is_null() || !device::enforcing() {
        return;
    }
    let info = create_info as *mut PS_CREATE_NOTIFY_INFO;
    // SAFETY: the OS passes a valid structure; Size guards forward/backward
    // layout differences before any field read.
    let size = unsafe { (*info).Size };
    if size < size_of::<PS_CREATE_NOTIFY_INFO>() {
        return;
    }

    let path = unsafe { image_path(info) };
    if path.is_empty() || path.len() > MAX_IMAGE_PATH_UTF16_UNITS {
        return;
    }
    let pid = process_id as usize as u32;

    // SAFETY: driver state is initialised before the callback can fire.
    match unsafe { device::lookup_verdict(path) } {
        Some(true) => {
            // Block before the first user instruction.
            // SAFETY: valid structure pointer; documented writable output field.
            unsafe {
                (*info).CreationStatus = STATUS_ACCESS_DENIED;
            }
        }
        Some(false) => {}
        None => {
            // Fail-open with bounded asynchronous evaluation request.
            // SAFETY: driver state initialised; submit is non-blocking.
            unsafe { device::request_verdict(VERDICT_KIND_PROCESS_CREATE, pid, path) };
        }
    }
}

/// Returns the most authoritative bounded UTF-16 slice: full file name when
/// available, otherwise the image base name.
unsafe fn image_path(info: *mut PS_CREATE_NOTIFY_INFO) -> &'static [u16] {
    // SAFETY: caller validated the structure; pointers are optional.
    unsafe {
        if !(*info).FileName.is_null() {
            if let Some(path) = unicode_slice(&*(*info).FileName) {
                return path;
            }
        }
        if !(*info).ImageFileName.is_null() {
            if let Some(path) = unicode_slice(&*(*info).ImageFileName) {
                return path;
            }
        }
    }
    &[]
}

/// Converts a kernel UNICODE_STRING into a bounded slice without allocation.
///
/// # Safety
/// `value.Buffer` must reference `value.Length` readable bytes or be null.
unsafe fn unicode_slice(value: &UNICODE_STRING) -> Option<&'static [u16]> {
    if value.Buffer.is_null() || value.Length == 0 || value.Length % 2 != 0 {
        return None;
    }
    let units = (value.Length / 2) as usize;
    if units > MAX_IMAGE_PATH_UTF16_UNITS {
        return None;
    }
    // SAFETY: buffer/length contract above; the OS owns the string for the
    // duration of the notify callback.
    Some(unsafe { slice::from_raw_parts(value.Buffer as *const u16, units) })
}

const _: () = assert!(PROTOCOL_VERSION >= 1);
const _: () = assert!(STATUS_SUCCESS == 0);
