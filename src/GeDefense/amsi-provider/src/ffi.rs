// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
//! Hand-written Win32/COM FFI.
//!
//! The provider is a zero-dependency `cdylib`: only `core` and this module are
//! available, so every type, constant and function is declared here explicitly.
//! The vtable layouts are taken verbatim from the Windows SDK `amsi.idl`
//! (`IAmsiStream` = 3e47f2e5-..., `IAntimalwareProvider` = b2cabfe3-...) and
//! from `unknwn.h` / `objidl.h` (`IUnknown`, `IClassFactory`).
#![allow(non_camel_case_types, non_snake_case)]

use core::ffi::c_void;

pub type HRESULT = i32;
pub type ULONG = u32;
pub type BOOL = i32;
pub type DWORD = u32;
pub type LPVOID = *mut c_void;
pub type LPWSTR = *mut u16;
pub type LPCWSTR = *const u16;
pub type HANDLE = *mut c_void;

pub const S_OK: HRESULT = 0;
pub const S_FALSE: HRESULT = 1;
#[cfg(test)]
pub const E_NOTIMPL: HRESULT = 0x8000_4001u32 as HRESULT;
pub const E_NOINTERFACE: HRESULT = 0x8000_4002u32 as HRESULT;
pub const E_POINTER: HRESULT = 0x8000_4003u32 as HRESULT;
#[cfg(test)]
pub const E_INVALIDARG: HRESULT = 0x8007_0057u32 as HRESULT;
pub const E_OUTOFMEMORY: HRESULT = 0x8007_000Eu32 as HRESULT;
pub const CLASS_E_NOAGGREGATION: HRESULT = 0x8004_0110u32 as HRESULT;
pub const CLASS_E_CLASSNOTAVAILABLE: HRESULT = 0x8004_0111u32 as HRESULT;

pub const DLL_PROCESS_ATTACH: u32 = 1;

pub const WIN32_TRUE: BOOL = 1;

pub const GENERIC_READ: DWORD = 0x8000_0000;
pub const GENERIC_WRITE: DWORD = 0x4000_0000;
pub const OPEN_EXISTING: DWORD = 3;
pub const FILE_FLAG_OVERLAPPED: DWORD = 0x4000_0000;
pub const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;

pub const ERROR_PIPE_BUSY: u32 = 231;
pub const ERROR_IO_PENDING: u32 = 997;

pub const WAIT_OBJECT_0: u32 = 0;
pub const WAIT_TIMEOUT: u32 = 258;

/// Token access / information classes from `winnt.h`.
pub const TOKEN_QUERY: DWORD = 0x0008;
pub const TOKEN_USER_CLASS: u32 = 1;

/// Windows built-in `WinLocalSystemSid`: S-1-5-18.
pub const LOCAL_SYSTEM_SUBAUTHORITY: u32 = 18;

/// AMSI result values from `amsi.idl`.
pub const AMSI_RESULT_CLEAN: i32 = 0;
pub const AMSI_RESULT_DETECTED: i32 = 32768;

/// AMSI_ATTRIBUTE values from `amsi.idl`.
pub const AMSI_ATTRIBUTE_APP_NAME: u32 = 0;
pub const AMSI_ATTRIBUTE_CONTENT_NAME: u32 = 1;
pub const AMSI_ATTRIBUTE_CONTENT_SIZE: u32 = 2;
pub const AMSI_ATTRIBUTE_CONTENT_ADDRESS: u32 = 3;
pub const AMSI_ATTRIBUTE_SESSION: u32 = 4;

/// Minimal GUID layout (matches `GUID` on both x86 and x64).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self {
            data1,
            data2,
            data3,
            data4,
        }
    }
}

/// IID_IUnknown {00000000-0000-0000-C000-000000000046}.
pub const IID_IUNKNOWN: Guid = Guid::new(0, 0, 0, [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]);
/// IID_IClassFactory {00000001-0000-0000-C000-000000000046}.
pub const IID_ICLASSFACTORY: Guid =
    Guid::new(1, 0, 0, [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]);
/// IID_IAntimalwareProvider {B2CABFE3-FE04-42B1-A5DF-08D483D4D125} (amsi.idl).
pub const IID_IANTIMALWAREPROVIDER: Guid = Guid::new(
    0xB2CA_BFE3,
    0xFE04,
    0x42B1,
    [0xA5, 0xDF, 0x08, 0xD4, 0x83, 0xD4, 0xD1, 0x25],
);

/// IAntimalwareProvider CLSID registered by the GeDefense installer:
/// {B2D685BE-C455-4C5E-A5E7-7CCE48C759C9}. This value is duplicated in
/// installer/Install-GeDefense.ps1 and installer/Uninstall-GeDefense.ps1.
pub const PROVIDER_CLSID: Guid = Guid::new(
    0xB2D6_85BE,
    0xC455,
    0x4C5E,
    [0xA5, 0xE7, 0x7C, 0xCE, 0x48, 0xC7, 0x59, 0xC9],
);

#[inline]
pub fn guid_equals(left: &Guid, right: &Guid) -> bool {
    left.data1 == right.data1
        && left.data2 == right.data2
        && left.data3 == right.data3
        && left.data4 == right.data4
}

#[repr(C)]
pub struct SecurityAttributes {
    pub length: u32,
    pub descriptor: LPVOID,
    pub inherit_handle: BOOL,
}

/// Struct layout mirrors Win32 `OVERLAPPED` (the union is expressed as two
/// 32-bit fields, which is layout-compatible on x86 and x64).
#[repr(C)]
pub struct Overlapped {
    pub internal: usize,
    pub internal_high: usize,
    pub offset: u32,
    pub offset_high: u32,
    pub h_event: HANDLE,
}

impl Overlapped {
    pub fn empty() -> Self {
        Self {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: core::ptr::null_mut(),
        }
    }
}

#[repr(C)]
pub struct IClassFactoryVtbl {
    pub query_interface:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HRESULT,
    pub add_ref: unsafe extern "system" fn(*mut c_void) -> ULONG,
    pub release: unsafe extern "system" fn(*mut c_void) -> ULONG,
    pub create_instance: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *const Guid,
        *mut *mut c_void,
    ) -> HRESULT,
    pub lock_server: unsafe extern "system" fn(*mut c_void, BOOL) -> HRESULT,
}

/// `IAmsiStream` vtable from amsi.idl (IUnknown + GetAttribute + Read).
#[repr(C)]
pub struct IAmsiStreamVtbl {
    pub query_interface:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HRESULT,
    pub add_ref: unsafe extern "system" fn(*mut c_void) -> ULONG,
    pub release: unsafe extern "system" fn(*mut c_void) -> ULONG,
    pub get_attribute:
        unsafe extern "system" fn(*mut c_void, u32, u32, *mut u8, *mut u32) -> HRESULT,
    pub read: unsafe extern "system" fn(*mut c_void, u64, u32, *mut u8, *mut u32) -> HRESULT,
}

#[repr(C)]
pub struct IAmsiStream {
    pub vtbl: *const IAmsiStreamVtbl,
}

/// `IAntimalwareProvider` vtable from amsi.idl.
#[repr(C)]
pub struct IAntimalwareProviderVtbl {
    pub query_interface:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HRESULT,
    pub add_ref: unsafe extern "system" fn(*mut c_void) -> ULONG,
    pub release: unsafe extern "system" fn(*mut c_void) -> ULONG,
    pub scan: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut i32) -> HRESULT,
    pub close_session: unsafe extern "system" fn(*mut c_void, u64),
    pub display_name: unsafe extern "system" fn(*mut c_void, *mut LPWSTR) -> HRESULT,
}

// SAFETY: the vtables only contain immutable function pointers. The vtable
// structures themselves are never mutated after static initialisation, so
// sharing them between threads is sound.
unsafe impl Sync for IClassFactoryVtbl {}
unsafe impl Sync for IAmsiStreamVtbl {}
unsafe impl Sync for IAntimalwareProviderVtbl {}

#[link(name = "kernel32")]
extern "system" {
    pub fn DisableThreadLibraryCalls(module: HANDLE) -> BOOL;
    pub fn GetTickCount64() -> u64;
    pub fn GetLastError() -> u32;
    pub fn CloseHandle(handle: HANDLE) -> BOOL;
    pub fn CreateFileW(
        file_name: LPCWSTR,
        desired_access: DWORD,
        share_mode: DWORD,
        security_attributes: *mut SecurityAttributes,
        creation_disposition: DWORD,
        flags_and_attributes: DWORD,
        template_file: HANDLE,
    ) -> HANDLE;
    pub fn WaitNamedPipeW(pipe_name: LPCWSTR, timeout: DWORD) -> BOOL;
    pub fn CreateEventW(
        event_attributes: *mut SecurityAttributes,
        manual_reset: BOOL,
        initial_state: BOOL,
        name: LPCWSTR,
    ) -> HANDLE;
    pub fn ResetEvent(event: HANDLE) -> BOOL;
    pub fn WriteFile(
        handle: HANDLE,
        buffer: *const u8,
        bytes_to_write: u32,
        bytes_written: *mut u32,
        overlapped: *mut Overlapped,
    ) -> BOOL;
    pub fn ReadFile(
        handle: HANDLE,
        buffer: *mut u8,
        bytes_to_read: u32,
        bytes_read: *mut u32,
        overlapped: *mut Overlapped,
    ) -> BOOL;
    pub fn WaitForSingleObject(handle: HANDLE, milliseconds: u32) -> u32;
    pub fn GetOverlappedResult(
        handle: HANDLE,
        overlapped: *mut Overlapped,
        bytes_transferred: *mut u32,
        wait: BOOL,
    ) -> BOOL;
    pub fn CancelIoEx(handle: HANDLE, overlapped: *mut Overlapped) -> BOOL;
    pub fn GetNamedPipeServerProcessId(pipe: HANDLE, server_process_id: *mut u32) -> BOOL;
    pub fn OpenProcess(desired_access: DWORD, inherit_handle: BOOL, process_id: DWORD) -> HANDLE;
    pub fn QueryFullProcessImageNameW(
        process: HANDLE,
        flags: DWORD,
        exe_name: LPWSTR,
        size: *mut u32,
    ) -> BOOL;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn OpenProcessToken(process: HANDLE, desired_access: DWORD, token: *mut HANDLE) -> BOOL;
    pub fn GetTokenInformation(
        token: HANDLE,
        token_information_class: u32,
        token_information: LPVOID,
        token_information_length: DWORD,
        return_length: *mut DWORD,
    ) -> BOOL;
}

#[link(name = "ole32")]
extern "system" {
    pub fn CoTaskMemAlloc(bytes: usize) -> LPVOID;
    #[cfg(test)]
    pub fn CoTaskMemFree(pointer: LPVOID);
}
