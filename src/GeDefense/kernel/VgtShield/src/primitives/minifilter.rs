// STATUS: PLATIN VGT SUPREME
//! Primitive 2: `FltRegisterFilter` minifilter (tamper shield + ransomware
//! circuit breaker).
//!
//! - **Tamper shield:** write/delete/set-information requests against the
//!   GeDefense data directory are denied for every process except the
//!   registered daemon PID. Path comparison is bounded and case-insensitive for
//!   A-Z only; no allocation and no dynamic string building.
//! - **Ransomware circuit breaker:** per-process write/rename burst accounting
//!   over a fixed tracker; exceeding the burst limit inside the window denies
//!   the request before the bytes are written.
//!
//! Registration is only attempted in ACTIVE boot mode. The altitude number is a
//! production prerequisite (Microsoft assigns anti-malware altitudes); the
//! value here is a documented placeholder to be replaced before submission.

use core::cell::SyncUnsafeCell;
use core::slice;

use crate::config::{
    MAX_IMAGE_PATH_UTF16_UNITS, PROTECTED_DATA_PREFIX_UTF16, RANSOMWARE_BURST_WINDOW_100NS,
    RANSOMWARE_TRACKER_CAPACITY, RANSOMWARE_WRITE_BURST_LIMIT,
};
use crate::device::{self, state_ptr};
use crate::framework::{
    self, current_stack_location, IoThreadToProcess, KeAcquireSpinLockRaiseToDpc,
    KeInitializeSpinLock, KeQueryInterruptTime, KeReleaseSpinLock, PsGetProcessId,
    FLTFL_OPERATION_REGISTRATION_SKIP_CACHED_IO, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO,
    FLT_CALLBACK_DATA, FLT_FILE_NAME_INFORMATION, FLT_FILE_NAME_NORMALIZED,
    FLT_FILE_NAME_QUERY_DEFAULT, FLT_OPERATION_REGISTRATION, FLT_PREOP_COMPLETE,
    FLT_PREOP_SUCCESS_NO_CALLBACK, FLT_REGISTRATION, FLT_REGISTRATION_VERSION,
    IRP_MJ_SET_INFORMATION_FILTER, IRP_MJ_WRITE_FILTER, KSPIN_LOCK, PVOID,
};
use crate::ntstatus::{nt_error, STATUS_ACCESS_DENIED, STATUS_SUCCESS};

#[derive(Clone, Copy)]
struct BurstEntry {
    pid: u32,
    window_start_100ns: i64,
    count: u32,
    valid: bool,
}

const EMPTY_BURST: BurstEntry = BurstEntry {
    pid: 0,
    window_start_100ns: 0,
    count: 0,
    valid: false,
};

struct RansomwareTracker {
    entries: [BurstEntry; RANSOMWARE_TRACKER_CAPACITY],
    lock: KSPIN_LOCK,
    initialized: bool,
}

impl RansomwareTracker {
    const fn new() -> Self {
        Self {
            entries: [EMPTY_BURST; RANSOMWARE_TRACKER_CAPACITY],
            lock: KSPIN_LOCK { Lock: 0 },
            initialized: false,
        }
    }
}

static TRACKER: SyncUnsafeCell<RansomwareTracker> = SyncUnsafeCell::new(RansomwareTracker::new());

/// Records one write/rename for `pid` and returns `true` when the burst limit is
/// exceeded inside the window.
unsafe fn write_burst_exceeded(pid: u32) -> bool {
    // SAFETY: tracker is initialised in `register` at PASSIVE_LEVEL and its
    // spin lock protects every entry access afterwards.
    unsafe {
        let tracker = &mut *TRACKER.get();
        if !tracker.initialized || pid <= 4 {
            return false;
        }
        let now = KeQueryInterruptTime() as i64;
        let set_index = (pid as usize) & (RANSOMWARE_TRACKER_CAPACITY - 1);
        let old_irql = KeAcquireSpinLockRaiseToDpc(&mut tracker.lock);
        let mut exceeded = false;
        if let Some(entry) = tracker.entries.get_mut(set_index) {
            if !entry.valid
                || entry.pid != pid
                || now - entry.window_start_100ns >= RANSOMWARE_BURST_WINDOW_100NS
            {
                entry.pid = pid;
                entry.window_start_100ns = now;
                entry.count = 1;
                entry.valid = true;
            } else {
                entry.count = entry.count.saturating_add(1);
                if entry.count > RANSOMWARE_WRITE_BURST_LIMIT {
                    exceeded = true;
                }
            }
        }
        KeReleaseSpinLock(&mut tracker.lock, old_irql);
        exceeded
    }
}

/// Registers the minifilter and starts filtering.
///
/// # Safety
/// DriverEntry context only; exactly once.
pub unsafe fn register() -> bool {
    // SAFETY: single-threaded DriverEntry at PASSIVE_LEVEL.
    unsafe {
        let tracker = &mut *TRACKER.get();
        if !tracker.initialized {
            KeInitializeSpinLock(&mut tracker.lock);
            tracker.initialized = true;
        }

        let operation_registration = [
            FLT_OPERATION_REGISTRATION {
                MajorFunction: crate::framework::IRP_MJ_CREATE,
                Reserved0: 0,
                _padding: 0,
                Flags: FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO
                    | FLTFL_OPERATION_REGISTRATION_SKIP_CACHED_IO,
                PreOperation: pre_operation as usize as PVOID,
                PostOperation: core::ptr::null_mut(),
                Reserved1: core::ptr::null_mut(),
            },
            FLT_OPERATION_REGISTRATION {
                MajorFunction: IRP_MJ_WRITE_FILTER,
                Reserved0: 0,
                _padding: 0,
                Flags: FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO
                    | FLTFL_OPERATION_REGISTRATION_SKIP_CACHED_IO,
                PreOperation: pre_operation as usize as PVOID,
                PostOperation: core::ptr::null_mut(),
                Reserved1: core::ptr::null_mut(),
            },
            FLT_OPERATION_REGISTRATION {
                MajorFunction: IRP_MJ_SET_INFORMATION_FILTER,
                Reserved0: 0,
                _padding: 0,
                Flags: FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO
                    | FLTFL_OPERATION_REGISTRATION_SKIP_CACHED_IO,
                PreOperation: pre_operation as usize as PVOID,
                PostOperation: core::ptr::null_mut(),
                Reserved1: core::ptr::null_mut(),
            },
        ];

        let registration = FLT_REGISTRATION {
            Size: core::mem::size_of::<FLT_REGISTRATION>() as u16,
            Version: FLT_REGISTRATION_VERSION,
            Flags: 0,
            ContextRegistration: core::ptr::null_mut(),
            OperationRegistration: operation_registration.as_ptr() as PVOID,
            FilterUnloadCallback: filter_unload as usize as PVOID,
            InstanceSetupCallback: core::ptr::null_mut(),
            InstanceQueryTeardownCallback: core::ptr::null_mut(),
            InstanceTeardownStartCallback: core::ptr::null_mut(),
            InstanceTeardownCompleteCallback: core::ptr::null_mut(),
            GenerateFileNameCallback: core::ptr::null_mut(),
            NormalizeNameComponentCallback: core::ptr::null_mut(),
            NormalizeNameComponentExCallback: core::ptr::null_mut(),
            NotificationCallback: core::ptr::null_mut(),
            SectionNotificationCallback: core::ptr::null_mut(),
        };

        // NOTE: the minifilter altitude is declared in the driver INF
        // (DefaultInstall registry "Altitude"), not in FLT_REGISTRATION. The
        // production altitude must be requested from Microsoft; "328510" is the
        // documented pre-submission placeholder used by the INF.
        let state = &mut *state_ptr();
        if state.driver_object.is_null() {
            return false;
        }
        let mut filter: PVOID = core::ptr::null_mut();
        let status = framework::FltRegisterFilter(state.driver_object, &registration, &mut filter);
        if nt_error(status) || filter.is_null() {
            return false;
        }
        let status = framework::FltStartFiltering(filter);
        if nt_error(status) {
            framework::FltUnregisterFilter(filter);
            return false;
        }
        state.filter = filter;
    }
    true
}

/// Unregisters the minifilter idempotently.
///
/// # Safety
/// DriverUnload context only; the filter manager drains callbacks.
pub unsafe fn unregister() {
    // SAFETY: contract above.
    unsafe {
        let state = &mut *state_ptr();
        if state.filter.is_null() {
            return;
        }
        framework::FltUnregisterFilter(state.filter);
        state.filter = core::ptr::null_mut();
    }
}

unsafe extern "system" fn filter_unload(_filter: PVOID) -> i32 {
    // The filter manager calls this exactly once; all unregistration is done by
    // DriverUnload so the callback is a no-op success.
    STATUS_SUCCESS
}

unsafe extern "system" fn pre_operation(
    data: *mut FLT_CALLBACK_DATA,
    _flt_objects: PVOID,
    _completion_context: PVOID,
) -> u32 {
    if data.is_null() || !device::enforcing() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: valid callback data owned by the filter manager for this call.
    let (major_function, thread) = unsafe {
        let iopb = (*data).Iopb;
        if iopb.is_null() {
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
        ((*iopb).MajorFunction, (*data).Thread)
    };
    if thread.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: thread objects are valid for the callback duration.
    let process = unsafe { IoThreadToProcess(thread) };
    if process.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: process object owned by the kernel.
    let pid = unsafe { PsGetProcessId(process) } as usize as u32;
    let service_pid = device::current_service_pid();

    // SAFETY: `data` is valid; the file name information is released on every
    // path before returning.
    let mut name_info: *mut FLT_FILE_NAME_INFORMATION = core::ptr::null_mut();
    let status = unsafe {
        framework::FltGetFileNameInformation(
            data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
            &mut name_info,
        )
    };
    if nt_error(status) || name_info.is_null() {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    // SAFETY: valid structure with an owned Name buffer.
    unsafe {
        let _ = framework::FltParseFileNameInformation(name_info);
    }

    let is_mutation = major_function == IRP_MJ_SET_INFORMATION_FILTER
        || major_function == IRP_MJ_WRITE_FILTER
        || major_function == crate::framework::IRP_MJ_CREATE;
    let mut deny = false;
    // SAFETY: name info is valid until released.
    let path = unsafe { bounded_name(&(*name_info).Name) };
    if let Some(path) = path {
        if is_mutation
            && pid != service_pid
            && contains_prefix_ci(path, PROTECTED_DATA_PREFIX_UTF16)
        {
            deny = true;
        }
        if !deny
            && (major_function == IRP_MJ_WRITE_FILTER
                || major_function == IRP_MJ_SET_INFORMATION_FILTER)
            && pid != service_pid
        {
            // SAFETY: tracker initialised in register; bounded update.
            if unsafe { write_burst_exceeded(pid) } {
                deny = true;
            }
        }
    }

    // SAFETY: release the owned file name information exactly once.
    unsafe { framework::FltReleaseFileNameInformation(name_info) };

    if deny {
        // SAFETY: valid callback data; completion fields documented by the
        // filter manager. Returning FLT_PREOP_COMPLETE stops the I/O here.
        unsafe {
            (*data).IoStatus.Status = STATUS_ACCESS_DENIED;
            (*data).IoStatus.Information = 0;
        }
        return FLT_PREOP_COMPLETE;
    }
    FLT_PREOP_SUCCESS_NO_CALLBACK
}

unsafe fn bounded_name(value: &framework::UNICODE_STRING) -> Option<&'static [u16]> {
    if value.Buffer.is_null() || value.Length == 0 || value.Length % 2 != 0 {
        return None;
    }
    let units = (value.Length / 2) as usize;
    if units > MAX_IMAGE_PATH_UTF16_UNITS {
        return None;
    }
    // SAFETY: buffer/length contract above; owned for the callback duration.
    Some(unsafe { slice::from_raw_parts(value.Buffer as *const u16, units) })
}

/// Case-insensitive (A-Z only) substring search with hard bounds.
fn contains_prefix_ci(path: &[u16], prefix: &[u16]) -> bool {
    if prefix.is_empty() || path.len() < prefix.len() {
        return false;
    }
    let last_start = path.len() - prefix.len();
    for start in 0..=last_start {
        let mut matched = true;
        for offset in 0..prefix.len() {
            let left = match path.get(start + offset) {
                Some(value) => fold(*value),
                None => {
                    matched = false;
                    break;
                }
            };
            let right = match prefix.get(offset) {
                Some(value) => fold(*value),
                None => {
                    matched = false;
                    break;
                }
            };
            if left != right {
                matched = false;
                break;
            }
        }
        if matched {
            return true;
        }
    }
    false
}

fn fold(unit: u16) -> u16 {
    if (0x41..=0x5A).contains(&unit) {
        unit + 0x20
    } else {
        unit
    }
}

const _: () = assert!(core::mem::size_of::<BurstEntry>() == 24);
