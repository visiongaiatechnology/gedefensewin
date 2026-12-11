// STATUS: PLATIN VGT SUPREME
//! Primitive 3: `ObRegisterCallbacks` handle protection.
//!
//! Removes dangerous access rights from handles opened against the protected
//! GeDefense daemon (and suspended/resumed threads inside it):
//! `PROCESS_TERMINATE`, `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`,
//! `THREAD_SUSPEND_RESUME`, `THREAD_SET_CONTEXT`.
//!
//! The protected process is resolved in this order:
//!   1. the PID registered by the daemon via `IOCTL_REGISTER_SERVICE`;
//!   2. the 15-character image-name fallback `GEDEFENSE-WINDO` (kernel image
//!      name API is limited to 15 characters) so protection also holds before
//!      registration completes.
//!
//! `lsass.exe` handle operations are counted (monitoring only); access is not
//! stripped because legitimate security software and the OS itself open lsass
//! handles and a wrong strip could break system services. This residual gap is
//! documented in docs/KERNEL-VGTSHIELD-DESIGN.md.

use core::ptr::null_mut;

use crate::config::SERVICE_IMAGE_NAME_UTF16;
use crate::device::{self, state_ptr};
use crate::framework::{
    self, IoThreadToProcess, OB_CALLBACK_REGISTRATION, OB_OPERATION_HANDLE_CREATE,
    OB_OPERATION_HANDLE_DUPLICATE, OB_OPERATION_REGISTRATION, OB_PREOP_SUCCESS,
    OB_PRE_OPERATION_INFORMATION, PROCESS_TERMINATE, PROCESS_VM_OPERATION, PROCESS_VM_WRITE, PVOID,
    THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME, UNICODE_STRING,
};
use crate::ntstatus::{nt_error, STATUS_SUCCESS};

const ALTITUDE_UTF16: &[u16] = &[0x33, 0x32, 0x38, 0x35, 0x32, 0x30]; // "328520"
const PROCESS_ACCESS_STRIP: u32 = PROCESS_TERMINATE | PROCESS_VM_WRITE | PROCESS_VM_OPERATION;
const THREAD_ACCESS_STRIP: u32 = THREAD_SUSPEND_RESUME | THREAD_SET_CONTEXT;
const KERNEL_IMAGE_NAME_UNITS: usize = 15;

/// Registers process and thread object callbacks.
///
/// # Safety
/// DriverEntry context only; exactly once.
pub unsafe fn register() -> bool {
    // SAFETY: single-threaded DriverEntry at PASSIVE_LEVEL.
    unsafe {
        let state = &mut *state_ptr();
        let process_type = core::ptr::read_volatile(core::ptr::addr_of!(framework::PsProcessType));
        let thread_type = core::ptr::read_volatile(core::ptr::addr_of!(framework::PsThreadType));
        if process_type.is_null() || thread_type.is_null() {
            return false;
        }

        let registrations = [
            OB_OPERATION_REGISTRATION {
                ObjectType: process_type,
                Operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
                PreOperation: pre_operation as usize as PVOID,
                PostOperation: null_mut(),
            },
            OB_OPERATION_REGISTRATION {
                ObjectType: thread_type,
                Operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
                PreOperation: pre_operation as usize as PVOID,
                PostOperation: null_mut(),
            },
        ];
        let altitude = UNICODE_STRING {
            Length: (ALTITUDE_UTF16.len() * 2) as u16,
            MaximumLength: (ALTITUDE_UTF16.len() * 2) as u16,
            Buffer: ALTITUDE_UTF16.as_ptr() as *mut u16,
        };
        let registration = OB_CALLBACK_REGISTRATION {
            Version: framework::ObGetFilterVersion(),
            OperationRegistrationCount: registrations.len() as u16,
            Altitude: altitude,
            RegistrationContext: null_mut(),
            OperationRegistration: registrations.as_ptr() as PVOID,
        };

        let mut handle: PVOID = null_mut();
        let status = framework::ObRegisterCallbacks(&registration, &mut handle);
        if nt_error(status) || handle.is_null() {
            return false;
        }
        state.object_registration = handle;
    }
    true
}

/// Unregisters the object callbacks idempotently.
///
/// # Safety
/// DriverUnload context only; the OS drains in-flight callbacks.
pub unsafe fn unregister() {
    // SAFETY: contract above.
    unsafe {
        let state = &mut *state_ptr();
        if state.object_registration.is_null() {
            return;
        }
        framework::ObUnRegisterCallbacks(state.object_registration);
        state.object_registration = null_mut();
    }
}

unsafe extern "system" fn pre_operation(info: *mut OB_PRE_OPERATION_INFORMATION) -> u32 {
    if info.is_null() || !device::enforcing() {
        return OB_PREOP_SUCCESS;
    }
    // SAFETY: the OS passes a valid pre-operation structure; Parameters points
    // into the caller's operation context and is writable by the callback.
    let (object_type, object, parameters) = unsafe {
        let parameters = (*info).Parameters;
        ((*info).ObjectType, (*info).Object, parameters)
    };
    if object_type.is_null() || object.is_null() || parameters.is_null() {
        return OB_PREOP_SUCCESS;
    }

    // SAFETY: exported object type pointers are initialised by the kernel.
    let process_type =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!(framework::PsProcessType)) };
    // SAFETY: see above.
    let thread_type =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!(framework::PsThreadType)) };

    let mut target_pid: u32 = 0;
    let mut strip_mask: u32 = 0;
    let mut target_process: PVOID = null_mut();

    if object_type == process_type {
        target_process = object;
        strip_mask = PROCESS_ACCESS_STRIP;
    } else if object_type == thread_type {
        // SAFETY: thread object valid for the callback duration.
        target_process = unsafe { IoThreadToProcess(object) };
        strip_mask = THREAD_ACCESS_STRIP;
    } else {
        return OB_PREOP_SUCCESS;
    }
    if target_process.is_null() || strip_mask == 0 {
        return OB_PREOP_SUCCESS;
    }
    // SAFETY: process object valid for the callback duration.
    target_pid = unsafe { framework::PsGetProcessId(target_process) } as usize as u32;
    if target_pid <= 4 {
        return OB_PREOP_SUCCESS;
    }

    let service_pid = device::current_service_pid();
    let protected_by_pid = service_pid > 4 && target_pid == service_pid;
    // SAFETY: process object valid; image name read is bounded by kernel layout.
    let protected_by_name = unsafe { image_name_is_service(target_process) };

    if protected_by_pid || protected_by_name {
        // SAFETY: Parameters is writable in a pre-operation callback; only the
        // desired access mask may be reduced, never increased.
        unsafe {
            (*parameters).DesiredAccess &= !strip_mask;
        }
        return OB_PREOP_SUCCESS;
    }

    // lsass monitoring: count suspicious handle operations without altering them.
    // SAFETY: process object valid; bounded image-name comparison.
    if unsafe { image_name_is_lsass(target_process) } {
        let old_irql = unsafe { crate::device::acquire_state_lock() };
        // SAFETY: state locked for the counter update.
        unsafe {
            if let Some(counter) = (*state_ptr()).lsa_tamper_observations.checked_add(1) {
                (*state_ptr()).lsa_tamper_observations = counter;
            }
        }
        unsafe { crate::device::release_state_lock(old_irql) };
    }

    OB_PREOP_SUCCESS
}

/// Compares the 15-character kernel image name against the protected daemon
/// image name (case-insensitive ASCII, no allocation).
///
/// # Safety
/// `process` must be a valid EPROCESS pointer.
unsafe fn image_name_is_service(process: PVOID) -> bool {
    // SAFETY: the kernel owns a 15-byte image name buffer for every process.
    let raw = unsafe { framework::PsGetProcessImageFileName(process) };
    if raw.is_null() {
        return false;
    }
    for index in 0..KERNEL_IMAGE_NAME_UNITS {
        // SAFETY: the kernel buffer is at least 15 bytes (ANSI_STRING bound).
        let observed = unsafe { core::ptr::read_volatile(raw.add(index) as *const u8) };
        if observed == 0 {
            return false;
        }
        let expected = match SERVICE_IMAGE_NAME_UTF16.get(index) {
            Some(unit) => fold_ascii(*unit),
            None => return false,
        };
        if fold_byte(observed) != expected {
            return false;
        }
    }
    true
}

/// Monotone bounded check for the lsass image name.
///
/// # Safety
/// `process` must be a valid EPROCESS pointer.
unsafe fn image_name_is_lsass(process: PVOID) -> bool {
    const LSASS: &[u8] = b"lsass.exe";
    // SAFETY: see image_name_is_service.
    let raw = unsafe { framework::PsGetProcessImageFileName(process) };
    if raw.is_null() {
        return false;
    }
    for (index, expected) in LSASS.iter().enumerate() {
        // SAFETY: bounded read within the 15-byte kernel image name.
        let observed = unsafe { core::ptr::read_volatile(raw.add(index) as *const u8) };
        if fold_byte(observed) != fold_byte(*expected) {
            return false;
        }
    }
    true
}

fn fold_byte(value: u8) -> u8 {
    if (b'A'..=b'Z').contains(&value) {
        value + 0x20
    } else if (b'a'..=b'z').contains(&value) {
        value
    } else {
        value
    }
}

fn fold_ascii(unit: u16) -> u8 {
    let narrowed = if unit > 0x7F { 0 } else { unit as u8 };
    fold_byte(narrowed)
}

const _: () = assert!(STATUS_SUCCESS == 0);
