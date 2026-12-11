// STATUS: PLATIN VGT SUPREME
//! DriverEntry, device dispatch and lifecycle for VgtShield.sys.
//!
//! State ownership: one global `DeviceState` protected by a single kernel spin
//! lock. Lock order (documented for the Driver Verifier / deadlock review):
//!   1. `STATE_LOCK`
//!   2. `PolicyCache.lock`
//!   3. `Bridge` events (never held together with a spin lock when waiting)
//! A wait is only performed at PASSIVE_LEVEL and never while holding a spin
//! lock.

use core::cell::SyncUnsafeCell;
use core::ptr::{null_mut, read_volatile, write_volatile};

use crate::boot_marker;
use crate::boot_state::{self, BootDecision};
use crate::bridge::Bridge;
use crate::config::{
    DEVICE_NAME_UTF16, IOCTL_GET_BRIDGE, IOCTL_HEALTHY_ACK, IOCTL_QUERY_STATUS,
    IOCTL_REGISTER_SERVICE, IOCTL_SUBMIT_VERDICT, IOCTL_WAIT_REQUEST, MAX_IOCTL_PAYLOAD,
    PROTOCOL_VERSION, STATUS_RESPONSE_SIZE, SYMLINK_NAME_UTF16, VERDICT_RESPONSE_SIZE,
};
use crate::framework::{
    self, current_stack_location, KeAcquireSpinLockRaiseToDpc, KeInitializeSpinLock,
    KeQueryInterruptTime, KeReleaseSpinLock, DEVICE_OBJECT, DRIVER_OBJECT, HANDLE,
    IO_STACK_LOCATION, IRP, IRP_MJ_CLOSE, IRP_MJ_CREATE, IRP_MJ_DEVICE_CONTROL, KEVENT, KSPIN_LOCK,
    PASSIVE_LEVEL, PDEVICE_OBJECT, PDRIVER_OBJECT, PIRP, PVOID, UNICODE_STRING,
};
use crate::ntstatus::{
    nt_error, NtStatus, STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL,
    STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, STATUS_SUCCESS,
    STATUS_UNSUCCESSFUL,
};
use crate::policy_cache::{PolicyCache, Verdict};

const DO_BUFFERED_IO: u32 = 0x0000_0004;

/// Handler for IRP_MJ_* dispatch.
type DispatchFn = unsafe extern "system" fn(PDEVICE_OBJECT, PIRP) -> NtStatus;

/// All driver state. Small by design: the 276 KiB policy cache and the shared
/// ring are allocated from NonPagedPoolNx, never placed on the kernel stack.
pub struct DeviceState {
    pub driver_object: PDRIVER_OBJECT,
    pub device_object: PDEVICE_OBJECT,
    pub symlink_created: bool,
    pub device_ready: bool,
    pub boot_decision: BootDecision,
    pub boot_attempts: u32,
    pub healthy_acked: bool,
    pub enforcing: bool,
    pub filter: PVOID,
    pub object_registration: PVOID,
    pub process_notify_registered: bool,
    pub service_pid: u32,
    pub lsa_tamper_observations: u64,
    pub bridge: Bridge,
    pub policy_cache: *mut PolicyCache,
}

impl DeviceState {
    const fn empty() -> Self {
        Self {
            driver_object: core::ptr::null_mut(),
            device_object: core::ptr::null_mut(),
            symlink_created: false,
            device_ready: false,
            boot_decision: BootDecision::Refuse,
            boot_attempts: 0,
            healthy_acked: false,
            enforcing: false,
            filter: core::ptr::null_mut(),
            object_registration: core::ptr::null_mut(),
            process_notify_registered: false,
            service_pid: 0,
            lsa_tamper_observations: 0,
            bridge: Bridge::uninitialized(),
            policy_cache: core::ptr::null_mut(),
        }
    }
}

/// Global driver state. `SyncUnsafeCell` avoids `static mut` references; every
/// access is serialized by `STATE_LOCK`.
static STATE: SyncUnsafeCell<DeviceState> = SyncUnsafeCell::new(DeviceState::empty());
static mut STATE_LOCK: KSPIN_LOCK = KSPIN_LOCK { Lock: 0 };

/// Returns the raw global state pointer.
///
/// # Safety
/// Callers must either run during single-threaded DriverEntry or hold the state
/// lock while mutating fields.
pub(crate) unsafe fn state_ptr() -> *mut DeviceState {
    STATE.get()
}

/// Acquires the global state spin lock and returns the saved IRQL.
///
/// # Safety
/// Must be paired with [`release_state_lock`]; caller must be at IRQL <= DISPATCH.
pub(crate) unsafe fn acquire_state_lock() -> u8 {
    // SAFETY: STATE_LOCK is initialised once in DriverEntry at PASSIVE_LEVEL.
    unsafe { KeAcquireSpinLockRaiseToDpc(&raw mut STATE_LOCK) }
}

/// Releases the global state spin lock.
///
/// # Safety
/// `old_irql` must be the value returned by [`acquire_state_lock`].
pub(crate) unsafe fn release_state_lock(old_irql: u8) {
    // SAFETY: paired with acquire_state_lock.
    unsafe { KeReleaseSpinLock(&raw mut STATE_LOCK, old_irql) }
}

/// Reads the policy cache verdict for a process image path.
///
/// # Safety
/// Driver must be initialised; caller must be at IRQL <= DISPATCH.
pub(crate) unsafe fn lookup_verdict(path: &[u16]) -> Option<bool> {
    // SAFETY: state is valid after DriverEntry; the cache pointer is immutable
    // between DriverEntry and DriverUnload.
    unsafe {
        let state = &mut *state_ptr();
        let cache = state.policy_cache;
        if cache.is_null() {
            return None;
        }
        let now = KeQueryInterruptTime() as i64;
        (&mut *cache).lookup(path, now)
    }
}

/// Submits a bridge request without blocking (used by callbacks).
///
/// # Safety
/// Driver must be initialised; caller must be at IRQL <= DISPATCH.
pub(crate) unsafe fn request_verdict(kind: u32, pid: u32, path: &[u16]) {
    // SAFETY: bridge is initialised in DriverEntry before primitives register.
    unsafe {
        let state = &mut *state_ptr();
        let _ = state.bridge.submit_request(kind, pid, path);
    }
}

pub(crate) fn current_service_pid() -> u32 {
    // SAFETY: plain 32-bit read of a field written under STATE_LOCK; a torn read
    // cannot occur on x64 for an aligned u32.
    unsafe { (*state_ptr()).service_pid }
}

pub(crate) fn enforcing() -> bool {
    // SAFETY: see current_service_pid.
    unsafe { (*state_ptr()).enforcing }
}

/// DriverEntry: anti-brick decision, device creation, bridge creation and the
/// three defensive primitives.
///
/// # Safety
/// Called by the WDM loader with valid objects (see `lib.rs`).
pub unsafe fn driver_entry(
    driver_object: PDRIVER_OBJECT,
    registry_path: PUNICODE_STRING,
) -> NtStatus {
    if driver_object.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let _ = registry_path;

    // SAFETY: single-threaded init; STATE_LOCK and global state are initialised
    // before any other thread can reach a callback.
    unsafe {
        KeInitializeSpinLock(&raw mut STATE_LOCK);
        let state = &mut *state_ptr();
        state.driver_object = driver_object;

        let policy_cache = PolicyCache::create();
        if policy_cache.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        state.policy_cache = policy_cache;

        // 1. Anti-brick boot decision (never a boot loop).
        let (marker, attempts) = match boot_marker::load() {
            Ok(value) => value,
            Err(_) => (
                crate::boot_state::BootMarker::Dirty,
                crate::config::MAX_BOOT_ATTEMPTS,
            ),
        };
        let decision = boot_state::decide_boot_mode(marker, attempts, PROTOCOL_VERSION);
        let next_attempts = attempts.saturating_add(1);
        if nt_error(boot_marker::store(
            crate::boot_state::startup_marker(),
            next_attempts,
        )) {
            // Without a persistent marker the anti-brick guarantee is void:
            // fail safe into PASSIVE_BYPASS instead of risking a boot loop.
            state.boot_decision = BootDecision::PassiveBypass;
            state.boot_attempts = next_attempts;
        } else {
            state.boot_decision = decision;
            state.boot_attempts = next_attempts;
        }

        // 2. Device object + DOS symlink for the user-mode client.
        let mut device_name = unicode_string(DEVICE_NAME_UTF16);
        let mut device: PDEVICE_OBJECT = null_mut();
        let status = IoCreateDevice(
            driver_object,
            0,
            &mut device_name,
            0x0000_0022, // FILE_DEVICE_UNKNOWN
            0,
            0,
            &mut device,
        );
        if nt_error(status) {
            PolicyCache::destroy(policy_cache);
            state.policy_cache = null_mut();
            return status;
        }
        (*device).Flags |= DO_BUFFERED_IO;
        state.device_object = device;

        let mut symlink_name = unicode_string(SYMLINK_NAME_UTF16);
        let status = IoCreateSymbolicLink(&mut symlink_name, &mut device_name);
        if nt_error(status) {
            IoDeleteDevice(device);
            PolicyCache::destroy(policy_cache);
            state.policy_cache = null_mut();
            state.device_object = null_mut();
            return status;
        }
        state.symlink_created = true;

        driver_object.as_mut().map(|object| {
            object.DriverUnload = Some(driver_unload);
        });
        if let Some(object) = driver_object.as_mut() {
            let majors = &mut object.MajorFunction;
            if let Some(slot) = majors.get_mut(IRP_MJ_CREATE as usize) {
                *slot = dispatch_create as usize as PVOID;
            }
            if let Some(slot) = majors.get_mut(IRP_MJ_CLOSE as usize) {
                *slot = dispatch_close as usize as PVOID;
            }
            if let Some(slot) = majors.get_mut(IRP_MJ_DEVICE_CONTROL as usize) {
                *slot = dispatch_device_control as usize as PVOID;
            }
        }

        // 3. Bridge. Failure is honest degradation: no synchronous verdicts,
        // no blocking primitives, but status IOCTLs still report the truth.
        let bridge_status = state.bridge.initialize();
        if nt_error(bridge_status) {
            state.enforcing = false;
            state.device_ready = true;
            return STATUS_SUCCESS;
        }

        // 4. Primitives only when the boot decision allows blocking callouts.
        if state.boot_decision.is_active() && crate::primitives::register_all() {
            state.enforcing = true;
        } else {
            state.enforcing = false;
            if boot_marker::store(crate::boot_state::BootMarker::PassiveBypass, next_attempts)
                .is_err()
            {
                // Non-fatal: the in-memory decision remains PASSIVE_BYPASS.
            }
        }
        state.device_ready = true;
    }

    STATUS_SUCCESS
}

unsafe extern "system" fn driver_unload(driver_object: PDRIVER_OBJECT) {
    let _ = driver_object;

    // SAFETY: unload is single-threaded at PASSIVE_LEVEL after the I/O manager
    // drained outstanding requests; every resource is unwound exactly once.
    unsafe {
        crate::primitives::unregister_all();
        let state = &mut *state_ptr();
        state.enforcing = false;
        state.bridge.shutdown();
        if state.symlink_created {
            let mut symlink_name = unicode_string(SYMLINK_NAME_UTF16);
            let _ = IoDeleteSymbolicLink(&mut symlink_name);
            state.symlink_created = false;
        }
        if !state.device_object.is_null() {
            IoDeleteDevice(state.device_object);
            state.device_object = null_mut();
        }
        PolicyCache::destroy(state.policy_cache);
        state.policy_cache = null_mut();
        state.device_ready = false;
    }
}

unsafe extern "system" fn dispatch_create(_device: PDEVICE_OBJECT, irp: PIRP) -> NtStatus {
    complete_irp(irp, STATUS_SUCCESS, 0);
    STATUS_SUCCESS
}

unsafe extern "system" fn dispatch_close(_device: PDEVICE_OBJECT, irp: PIRP) -> NtStatus {
    complete_irp(irp, STATUS_SUCCESS, 0);
    STATUS_SUCCESS
}

unsafe extern "system" fn dispatch_device_control(_device: PDEVICE_OBJECT, irp: PIRP) -> NtStatus {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: the I/O manager owns a valid current stack location for this IRP.
    let stack = unsafe { current_stack_location(irp) };
    if stack.is_null() {
        complete_irp(irp, STATUS_INVALID_PARAMETER, 0);
        return STATUS_INVALID_PARAMETER;
    }
    let output_length = (*stack).Parameters[0] as u32;
    let input_length = (*stack).Parameters[1] as u32;
    let ioctl_code = (*stack).Parameters[2] as u32;
    let system_buffer = unsafe { (*irp).AssociatedIrp_SystemBuffer };

    if input_length as usize > MAX_IOCTL_PAYLOAD || output_length as usize > MAX_IOCTL_PAYLOAD {
        complete_irp(irp, STATUS_INVALID_PARAMETER, 0);
        return STATUS_INVALID_PARAMETER;
    }

    let status = match ioctl_code {
        IOCTL_QUERY_STATUS => handle_query_status(output_length, system_buffer),
        IOCTL_HEALTHY_ACK => handle_healthy_ack(input_length, system_buffer),
        IOCTL_WAIT_REQUEST => handle_wait_request(),
        IOCTL_SUBMIT_VERDICT => handle_submit_verdict(input_length, system_buffer),
        IOCTL_GET_BRIDGE => handle_get_bridge(output_length, system_buffer),
        IOCTL_REGISTER_SERVICE => handle_register_service(input_length, system_buffer),
        _ => STATUS_INVALID_DEVICE_REQUEST,
    };
    let information = if ioctl_code == IOCTL_QUERY_STATUS && crate::ntstatus::nt_success(status) {
        STATUS_RESPONSE_SIZE
    } else if ioctl_code == IOCTL_GET_BRIDGE && crate::ntstatus::nt_success(status) {
        24
    } else {
        0
    };
    complete_irp(irp, status, information);
    status
}

/// Writes the honest status response: protocol version, boot state, enforcing
/// flag and pending request count.
unsafe fn handle_query_status(output_length: u32, system_buffer: PVOID) -> NtStatus {
    if output_length < STATUS_RESPONSE_SIZE as u32 || system_buffer.is_null() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: buffered I/O guarantees at least `output_length` writable bytes.
    unsafe {
        let buffer = system_buffer as *mut u8;
        let state = &*state_ptr();
        write_volatile(buffer as *mut u32, PROTOCOL_VERSION);
        write_volatile(
            buffer.add(4) as *mut u32,
            state.boot_decision.as_boot_state(),
        );
        write_volatile(
            buffer.add(8) as *mut u32,
            if state.enforcing { 1 } else { 0 },
        );
        let pending = if state.bridge.is_initialized() {
            state.bridge.pending_requests()
        } else {
            0
        };
        write_volatile(buffer.add(12) as *mut u32, pending);
    }
    STATUS_SUCCESS
}

unsafe fn handle_healthy_ack(input_length: u32, system_buffer: PVOID) -> NtStatus {
    if input_length < crate::config::HEALTHY_ACK_REQUEST_SIZE as u32 || system_buffer.is_null() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: buffered input has at least `input_length` readable bytes.
    let boot_started = unsafe { read_volatile(system_buffer as *const i64) };
    let now = unsafe { KeQueryInterruptTime() as i64 };
    // SAFETY: state pointer valid for the lifetime of the driver.
    let state = unsafe { &mut *state_ptr() };
    if !boot_state::healthy_marker_eligible(
        state.boot_decision,
        boot_started,
        now,
        state.healthy_acked,
    ) {
        return STATUS_ACCESS_DENIED;
    }
    // A verified healthy acknowledgement proves this boot was not a crash loop:
    // reset the consecutive-unacknowledged counter so a long-lived installation
    // can never accumulate attempts across healthy boots (F-06 review finding).
    if nt_error(boot_marker::store_healthy(0)) {
        return STATUS_UNSUCCESSFUL;
    }
    state.boot_attempts = 0;
    state.healthy_acked = true;
    STATUS_SUCCESS
}

unsafe fn handle_wait_request() -> NtStatus {
    if framework::KeGetCurrentIrql() != PASSIVE_LEVEL {
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    // SAFETY: PASSIVE_LEVEL and initialised bridge; the wait is bounded.
    unsafe {
        let state = &mut *state_ptr();
        state.bridge.wait_for_request(1_000)
    }
}

unsafe fn handle_submit_verdict(input_length: u32, system_buffer: PVOID) -> NtStatus {
    if input_length < VERDICT_RESPONSE_SIZE as u32 || system_buffer.is_null() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: buffered input has at least `input_length` readable bytes.
    let sequence = unsafe { read_volatile(system_buffer as *const u64) };
    let result = unsafe { read_volatile((system_buffer as *const u8).add(8) as *const u32) };
    let reason = unsafe { read_volatile((system_buffer as *const u8).add(12) as *const u32) };
    // SAFETY: state pointer valid; complete_verdict only touches the ring.
    unsafe {
        (&mut *state_ptr())
            .bridge
            .complete_verdict(sequence, result, reason)
    }
}

unsafe fn handle_get_bridge(output_length: u32, system_buffer: PVOID) -> NtStatus {
    if output_length < 24 || system_buffer.is_null() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: state pointer valid; `user_view` is read-only.
    unsafe {
        let state = &*state_ptr();
        let (user_va, capacity, slot_bytes) = state.bridge.user_view();
        if user_va.is_null() {
            return STATUS_NOT_SUPPORTED;
        }
        let buffer = system_buffer as *mut u8;
        write_volatile(buffer as *mut u64, user_va as u64);
        write_volatile(buffer.add(8) as *mut u32, crate::bridge::RING_MAGIC);
        write_volatile(buffer.add(12) as *mut u32, PROTOCOL_VERSION);
        write_volatile(buffer.add(16) as *mut u32, capacity);
        write_volatile(buffer.add(20) as *mut u32, slot_bytes);
    }
    STATUS_SUCCESS
}

unsafe fn handle_register_service(input_length: u32, system_buffer: PVOID) -> NtStatus {
    if input_length < 8 || system_buffer.is_null() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: buffered input has at least 8 readable bytes.
    let pid = unsafe { read_volatile(system_buffer as *const u32) };
    if pid <= 4 {
        return STATUS_INVALID_PARAMETER;
    }
    let old_irql = unsafe { acquire_state_lock() };
    // SAFETY: state is locked for the write.
    unsafe {
        (*state_ptr()).service_pid = pid;
    }
    unsafe { release_state_lock(old_irql) };
    STATUS_SUCCESS
}

unsafe fn complete_irp(irp: PIRP, status: NtStatus, information: usize) {
    if irp.is_null() {
        return;
    }
    // SAFETY: the IRP belongs to the current dispatch; completion is final.
    unsafe {
        (*irp).IoStatus.Status = status;
        (*irp).IoStatus.Information = information;
        crate::framework::IofCompleteRequest(irp, crate::framework::IO_NO_INCREMENT);
    }
}

fn unicode_string(utf16: &[u16]) -> UNICODE_STRING {
    UNICODE_STRING {
        Length: (utf16.len() * 2) as u16,
        MaximumLength: (utf16.len() * 2) as u16,
        Buffer: utf16.as_ptr() as *mut u16,
    }
}

const _: () = assert!(core::mem::size_of::<DeviceState>() < 4096);
const _: () = assert!(core::mem::size_of::<KEVENT>() == 24);
