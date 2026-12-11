// STATUS: PLATIN VGT SUPREME
//! Registry persistence of the boot circuit-breaker marker.
//!
//! Only two REG_DWORD values under the driver's own service Parameters key are
//! read/written. No variable-length data, no strings, no allocation: a corrupt
//! or missing value can only degrade the boot decision to PASSIVE_BYPASS, never
//! crash the kernel.

use crate::boot_state::BootMarker;
use crate::config::{
    BOOT_MARKER_KEY_UTF16, MAX_BOOT_ATTEMPTS, VALUE_BOOT_ATTEMPTS_UTF16, VALUE_BOOT_MARKER_UTF16,
};
use crate::framework::{
    self, HANDLE, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_VALUE_PARTIAL_INFORMATION,
    KEY_VALUE_PARTIAL_INFORMATION_DWORD, OBJECT_ATTRIBUTES, OBJ_CASE_INSENSITIVE,
    OBJ_KERNEL_HANDLE, PASSIVE_LEVEL, REG_DWORD, UNICODE_STRING,
};
use crate::ntstatus::{nt_error, NtStatus, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_UNSUCCESSFUL};

/// Loads (marker, attempts). A missing key/value is a first install and maps to
/// `(Uninitialized, 0)`; any other failure is returned so the caller can fail
/// safe instead of assuming a clean boot.
pub fn load() -> Result<(BootMarker, u32), NtStatus> {
    // SAFETY: both calls run at PASSIVE_LEVEL, operate on a fixed stack buffer
    // and close the kernel handle on every path.
    unsafe {
        if framework::KeGetCurrentIrql() != PASSIVE_LEVEL {
            return Err(STATUS_UNSUCCESSFUL);
        }
        let key = match open_key(KEY_QUERY_VALUE) {
            Ok(handle) => handle,
            Err(status) => {
                if status == STATUS_OBJECT_NAME_NOT_FOUND {
                    return Ok((BootMarker::Uninitialized, 0));
                }
                return Err(status);
            }
        };

        let marker_result = read_dword(key, VALUE_BOOT_MARKER_UTF16);
        let attempts_result = read_dword(key, VALUE_BOOT_ATTEMPTS_UTF16);
        let _ = framework::ZwClose(key);

        let attempts = match attempts_result {
            Ok(value) => value.min(MAX_BOOT_ATTEMPTS.saturating_mul(4)),
            Err(_) => 0,
        };
        let marker = match marker_result {
            Ok(value) => BootMarker::from_u32(value).unwrap_or(BootMarker::Dirty),
            Err(status) => {
                if status == STATUS_OBJECT_NAME_NOT_FOUND {
                    BootMarker::Uninitialized
                } else {
                    return Err(status);
                }
            }
        };
        Ok((marker, attempts))
    }
}

/// Persists the startup marker and the incremented attempt counter.
pub fn store(marker: BootMarker, attempts: u32) -> NtStatus {
    // SAFETY: see `load`; both values are fixed-size REG_DWORDs.
    unsafe {
        if framework::KeGetCurrentIrql() != PASSIVE_LEVEL {
            return STATUS_UNSUCCESSFUL;
        }
        let key = match open_key(KEY_SET_VALUE) {
            Ok(handle) => handle,
            Err(status) => return status,
        };

        let mut marker_value = marker.as_u32();
        let marker_status = write_dword(key, VALUE_BOOT_MARKER_UTF16, &mut marker_value);
        if nt_error(marker_status) {
            let _ = framework::ZwClose(key);
            return marker_status;
        }

        let mut attempts_value = attempts;
        let attempts_status = write_dword(key, VALUE_BOOT_ATTEMPTS_UTF16, &mut attempts_value);
        let close_status = framework::ZwClose(key);
        if nt_error(attempts_status) {
            return attempts_status;
        }
        close_status
    }
}

/// Persists the healthy marker after a valid acknowledgement.
pub fn store_healthy(attempts: u32) -> NtStatus {
    store(BootMarker::Healthy, attempts)
}

unsafe fn open_key(access: u32) -> Result<HANDLE, NtStatus> {
    let mut name = make_unicode_string(BOOT_MARKER_KEY_UTF16);
    let mut attributes = OBJECT_ATTRIBUTES {
        Length: core::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: &mut name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };
    let mut key: HANDLE = core::ptr::null_mut();
    // SAFETY: `name` and `attributes` are valid stack objects for the duration
    // of the synchronous call.
    let status = unsafe { framework::ZwOpenKey(&mut key, access, &mut attributes) };
    if nt_error(status) {
        return Err(status);
    }
    Ok(key)
}

unsafe fn read_dword(key: HANDLE, value_name_utf16: &[u16]) -> Result<u32, NtStatus> {
    let mut name = make_unicode_string(value_name_utf16);
    let mut info = KEY_VALUE_PARTIAL_INFORMATION_DWORD {
        TitleIndex: 0,
        Type: 0,
        DataLength: 0,
        Data: 0,
    };
    let mut result_length: u32 = 0;
    // SAFETY: `info` is a fixed-size stack buffer with its real byte size.
    let status = unsafe {
        framework::ZwQueryValueKey(
            key,
            &mut name,
            KEY_VALUE_PARTIAL_INFORMATION,
            &mut info as *mut _ as *mut core::ffi::c_void,
            core::mem::size_of::<KEY_VALUE_PARTIAL_INFORMATION_DWORD>() as u32,
            &mut result_length,
        )
    };
    if nt_error(status) {
        return Err(status);
    }
    if info.Type != REG_DWORD || info.DataLength != 4 {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok(info.Data)
}

unsafe fn write_dword(key: HANDLE, value_name_utf16: &[u16], value: &mut u32) -> NtStatus {
    let mut name = make_unicode_string(value_name_utf16);
    // SAFETY: `value` points to a four-byte stack value owned by the caller.
    unsafe {
        framework::ZwSetValueKey(
            key,
            &mut name,
            0,
            REG_DWORD,
            value as *mut u32 as *mut core::ffi::c_void,
            4,
        )
    }
}

fn make_unicode_string(utf16: &[u16]) -> UNICODE_STRING {
    UNICODE_STRING {
        Length: (utf16.len() * 2) as u16,
        MaximumLength: (utf16.len() * 2) as u16,
        Buffer: utf16.as_ptr() as *mut u16,
    }
}
