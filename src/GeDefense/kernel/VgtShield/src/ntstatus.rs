// STATUS: PLATIN VGT SUPREME
//! NTSTATUS contract.
//!
//! Every fallible kernel operation returns `NtStatus`. `NT_SUCCESS` is the only
//! success test; comparing to zero directly is forbidden because informational
//! NTSTATUS values (`0x0000_0001` ..) are successful too.

/// Windows NTSTATUS (LONG).
pub type NtStatus = i32;

pub const STATUS_SUCCESS: NtStatus = 0x0000_0000;
pub const STATUS_UNSUCCESSFUL: NtStatus = 0xC000_0001u32 as i32;
pub const STATUS_INVALID_DEVICE_REQUEST: NtStatus = 0xC000_0010u32 as i32;
pub const STATUS_INVALID_PARAMETER: NtStatus = 0xC000_000Du32 as i32;
pub const STATUS_ACCESS_DENIED: NtStatus = 0xC000_0022u32 as i32;
pub const STATUS_BUFFER_TOO_SMALL: NtStatus = 0xC000_0023u32 as i32;
pub const STATUS_INSUFFICIENT_RESOURCES: NtStatus = 0xC000_009Au32 as i32;
pub const STATUS_DEVICE_NOT_READY: NtStatus = 0xC000_00A3u32 as i32;
pub const STATUS_TIMEOUT: NtStatus = 0x0000_0102;
pub const STATUS_NOT_SUPPORTED: NtStatus = 0xC000_00BBu32 as i32;
pub const STATUS_OBJECT_NAME_NOT_FOUND: NtStatus = 0xC000_0034u32 as i32;
pub const STATUS_PENDING: NtStatus = 0x0000_0103;
pub const STATUS_MORE_PROCESSING_REQUIRED: NtStatus = 0xC000_0016u32 as i32;
pub const STATUS_CANCELLED: NtStatus = 0xC000_0120u32 as i32;
pub const STATUS_FLT_DISALLOW_FS_WRITE: NtStatus = 0xC01C_0023u32 as i32;

/// The only correct success predicate for NTSTATUS values.
#[inline]
pub const fn nt_success(status: NtStatus) -> bool {
    status >= 0
}

/// Error complement of [`nt_success`].
#[inline]
pub const fn nt_error(status: NtStatus) -> bool {
    !nt_success(status)
}
