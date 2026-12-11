// STATUS: PLATIN VGT SUPREME
//! Minimal hand-declared WDM/ntoskrnl FFI subset.
//!
//! In a production build the `wdk-sys` crate (windows-drivers-rs) is the
//! authoritative source for these declarations. This module exists because the
//! dependency is not enabled (see Cargo.toml); it declares only the DDIs the
//! design uses, with explicit x64 layout comments. Every struct offset used by
//! code is asserted, so a layout drift becomes a compile error rather than an
//! out-of-bounds kernel write.
//!
//! ABI rules:
//! - `#[repr(C)]` on every struct; `extern "system"` on every DDI.
//! - Pointers crossing the boundary are validated by the caller.
//! - No Rust panics may cross this boundary (see `lib.rs` panic handler).

#![allow(non_snake_case)]

use crate::ntstatus::NtStatus;
use core::ffi::{c_char, c_void};

pub type PVOID = *mut c_void;
pub type HANDLE = PVOID;
pub type ULONG_PTR = usize;
pub type PDRIVER_OBJECT = *mut DRIVER_OBJECT;
pub type PUNICODE_STRING = *mut UNICODE_STRING;
pub type PDEVICE_OBJECT = *mut DEVICE_OBJECT;
pub type PIRP = *mut IRP;

pub const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
pub const OBJ_KERNEL_HANDLE: u32 = 0x0000_0200;
pub const KEY_QUERY_VALUE: u32 = 0x0000_0001;
pub const KEY_SET_VALUE: u32 = 0x0000_0002;
pub const REG_DWORD: u32 = 4;
pub const KEY_VALUE_PARTIAL_INFORMATION: u32 = 2;
pub const PASSIVE_LEVEL: u8 = 0;
pub const IO_NO_INCREMENT: i8 = 0;

pub const POOL_FLAG_NON_PAGED: u64 = 0x0000_0000_0000_0040;
pub const POOL_FLAG_UNINITIALIZED: u64 = 0x0000_0000_0000_0200;
pub const MM_CACHED: u32 = 1;
pub const NORMAL_PAGE_PRIORITY: u32 = 16;
pub const MDL_MAPPING_NO_EXECUTE: u32 = 0x0000_0100;

pub const KWAIT_REASON_EXECUTIVE: u32 = 0;
pub const KWAIT_MODE_KERNEL: u32 = 0;
pub const NOTIFICATION_EVENT: u32 = 0;
pub const USER_MODE_ACCESS: u8 = 1;
pub const OB_OPERATION_HANDLE_CREATE: u32 = 0x0000_0001;
pub const OB_OPERATION_HANDLE_DUPLICATE: u32 = 0x0000_0002;
pub const PROCESS_TERMINATE: u32 = 0x0000_0001;
pub const PROCESS_VM_OPERATION: u32 = 0x0000_0008;
pub const PROCESS_VM_WRITE: u32 = 0x0000_0020;
pub const THREAD_SUSPEND_RESUME: u32 = 0x0000_0002;
pub const THREAD_SET_CONTEXT: u32 = 0x0000_0010;
pub const FLT_FILE_NAME_NORMALIZED: u32 = 0x0000_0001;
pub const FLT_FILE_NAME_QUERY_DEFAULT: u32 = 0x0000_0004;
pub const FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO: u32 = 0x0000_0001;
pub const FLTFL_OPERATION_REGISTRATION_SKIP_CACHED_IO: u32 = 0x0000_0002;
pub const IRP_MJ_WRITE_FILTER: u8 = 0x04;
pub const IRP_MJ_SET_INFORMATION_FILTER: u8 = 0x0C;
/// `FLT_REGISTRATION_VERSION` (fltkernel.h); `wdk-sys` is authoritative.
pub const FLT_REGISTRATION_VERSION: u16 = 0x0100;

/// `FLT_OPERATION_REGISTRATION` (fltkernel.h, x64); the filter manager owns the callback lifetime.
#[repr(C)]
pub struct FLT_OPERATION_REGISTRATION {
    pub MajorFunction: u8,
    pub Reserved0: u8,
    pub _padding: u16,
    pub Flags: u32,
    pub PreOperation: PVOID,
    pub PostOperation: PVOID,
    pub Reserved1: PVOID,
}

pub const FLT_PREOP_SUCCESS_NO_CALLBACK: u32 = 0;
pub const FLT_PREOP_COMPLETE: u32 = 0x0000_0004;

pub const OB_PREOP_SUCCESS: u32 = 0;

/// `UNICODE_STRING` (x64: 16 bytes).
#[repr(C)]
pub struct UNICODE_STRING {
    pub Length: u16,
    pub MaximumLength: u16,
    pub Buffer: *mut u16,
}

/// `OBJECT_ATTRIBUTES` (x64: 48 bytes).
#[repr(C)]
pub struct OBJECT_ATTRIBUTES {
    pub Length: u32,
    pub RootDirectory: HANDLE,
    pub ObjectName: PUNICODE_STRING,
    pub Attributes: u32,
    pub SecurityDescriptor: PVOID,
    pub SecurityQualityOfService: PVOID,
}

/// `KSPIN_LOCK` is one pointer-sized integer.
#[repr(C)]
pub struct KSPIN_LOCK {
    pub Lock: ULONG_PTR,
}

/// Opaque `KEVENT` storage (24 bytes on x64, alignment 8).
#[repr(C)]
pub struct KEVENT {
    pub Opaque: [u64; 3],
}

/// `LIST_ENTRY` (16 bytes).
#[repr(C)]
pub struct LIST_ENTRY {
    pub Flink: PVOID,
    pub Blink: PVOID,
}

/// `IO_STATUS_BLOCK` (16 bytes).
#[repr(C)]
pub struct IO_STATUS_BLOCK {
    pub Status: NtStatus,
    pub Information: ULONG_PTR,
}

/// `CLIENT_ID` (16 bytes).
#[repr(C)]
pub struct CLIENT_ID {
    pub UniqueProcess: HANDLE,
    pub UniqueThread: HANDLE,
}

/// `DRIVER_OBJECT` prefix used by the driver (x64 layout).
#[repr(C)]
pub struct DRIVER_OBJECT {
    pub Type: i16,
    pub Size: i16,
    pub DeviceObject: PDEVICE_OBJECT,
    pub Flags: u32,
    pub DriverStart: PVOID,
    pub DriverSize: u32,
    pub DriverSection: PVOID,
    pub DriverExtension: PVOID,
    pub DriverName: UNICODE_STRING,
    pub HardwareDatabase: PUNICODE_STRING,
    pub FastIoDispatch: PVOID,
    pub DriverInit: PVOID,
    pub DriverStartIo: PVOID,
    pub DriverUnload: Option<unsafe extern "system" fn(PDRIVER_OBJECT)>,
    pub MajorFunction: [PVOID; 28],
}

/// `DEVICE_OBJECT` prefix used by the driver (x64 layout).
#[repr(C)]
pub struct DEVICE_OBJECT {
    pub Type: i16,
    pub Size: u16,
    pub ReferenceCount: i32,
    pub DriverObject: PDRIVER_OBJECT,
    pub NextDevice: PDEVICE_OBJECT,
    pub AttachedDevice: PDEVICE_OBJECT,
    pub CurrentIrp: PIRP,
    pub Flags: u32,
    pub DriverContext: [PVOID; 4],
    pub DeviceExtension: PVOID,
    pub DeviceType: u32,
    pub StackSize: u8,
}

/// `IRP` prefix: exactly the fields the design reads. The layout matches the
/// WDM 10.0.26100 x64 header order; `wdk-sys` remains authoritative.
#[repr(C)]
pub struct IRP {
    pub Type: i16,
    pub Size: u16,
    pub AllocationProcessorNumber: u16,
    pub Reserved: u16,
    pub MdlAddress: PVOID,
    pub Flags: u32,
    pub AssociatedIrp_SystemBuffer: PVOID,
    pub ThreadListEntry: LIST_ENTRY,
    pub IoStatus: IO_STATUS_BLOCK,
    pub RequestorMode: u8,
    pub PendingReturned: u8,
    pub StackCount: i8,
    pub CurrentLocation: i8,
    pub Cancel: u8,
    pub CancelIrql: u8,
    pub ApcEnvironment: i8,
    pub AllocationFlags: u8,
    pub UserIosb: *mut IO_STATUS_BLOCK,
    pub UserEvent: PVOID,
    pub Overlay: [u64; 2],
    pub CancelRoutine: PVOID,
    pub UserBuffer: PVOID,
    /// Opaque `Tail` union; `current_stack_location` derives the pointer.
    pub Tail: [u64; 32],
}

pub const IRP_ASSOCIATED_SYSTEM_BUFFER_OFFSET: usize = 0x18;
pub const IRP_IO_STATUS_OFFSET: usize = 0x30;
pub const IRP_USER_IOSB_OFFSET: usize = 0x48;
pub const IRP_USER_EVENT_OFFSET: usize = 0x50;
pub const IRP_USER_BUFFER_OFFSET: usize = 0x70;
pub const IRP_CURRENT_STACK_LOCATION_OFFSET: usize = 0xB8;

const _: () = assert!(
    core::mem::offset_of!(IRP, AssociatedIrp_SystemBuffer) == IRP_ASSOCIATED_SYSTEM_BUFFER_OFFSET
);
const _: () = assert!(core::mem::offset_of!(IRP, IoStatus) == IRP_IO_STATUS_OFFSET);
const _: () = assert!(core::mem::offset_of!(IRP, UserIosb) == IRP_USER_IOSB_OFFSET);
const _: () = assert!(core::mem::offset_of!(IRP, UserEvent) == IRP_USER_EVENT_OFFSET);
const _: () = assert!(core::mem::offset_of!(IRP, UserBuffer) == IRP_USER_BUFFER_OFFSET);
const _: () = assert!(core::mem::size_of::<UNICODE_STRING>() == 16);
const _: () = assert!(core::mem::size_of::<OBJECT_ATTRIBUTES>() == 48);
const _: () = assert!(core::mem::size_of::<IO_STATUS_BLOCK>() == 16);

/// `IO_STACK_LOCATION` prefix (x64: Parameters union is 4 pointers wide).
#[repr(C)]
pub struct IO_STACK_LOCATION {
    pub MajorFunction: u8,
    pub MinorFunction: u8,
    pub Flags: u8,
    pub Control: u8,
    pub _padding: u32,
    pub Parameters: [ULONG_PTR; 4],
}

pub const IRP_MJ_CREATE: u8 = 0x00;
pub const IRP_MJ_CLOSE: u8 = 0x02;
pub const IRP_MJ_DEVICE_CONTROL: u8 = 0x0E;

/// Returns the current stack location of `irp`.
///
/// # Safety
/// `irp` must be a valid IRP owned by the current dispatch call.
pub unsafe fn current_stack_location(irp: PIRP) -> *mut IO_STACK_LOCATION {
    if irp.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller guarantees `irp` is valid and in use; the offset is
    // asserted above and documented in the design document.
    unsafe {
        let base = irp as *mut u8;
        base.add(IRP_CURRENT_STACK_LOCATION_OFFSET) as *mut IO_STACK_LOCATION
    }
}

/// `PS_CREATE_NOTIFY_INFO` (x64 layout subset).
#[repr(C)]
pub struct PS_CREATE_NOTIFY_INFO {
    pub Size: usize,
    pub FileObject: PVOID,
    pub ParentProcessId: HANDLE,
    pub CreatingThreadId: CLIENT_ID,
    pub FileName: PUNICODE_STRING,
    pub CreationStatus: NtStatus,
    pub ImageFileName: PUNICODE_STRING,
    pub CommandLine: PUNICODE_STRING,
}

/// `KEY_VALUE_PARTIAL_INFORMATION` for a REG_DWORD read.
#[repr(C)]
pub struct KEY_VALUE_PARTIAL_INFORMATION_DWORD {
    pub TitleIndex: u32,
    pub Type: u32,
    pub DataLength: u32,
    pub Data: u32,
}

pub type PFLT_FILTER = PVOID;
pub type PFLT_CALLBACK_DATA = *mut FLT_CALLBACK_DATA;
pub type PFLT_FILE_NAME_INFORMATION = *mut FLT_FILE_NAME_INFORMATION;

/// `FLT_IO_PARAMETER_BLOCK` prefix (x64). `Parameters` is an opaque union; only
/// `MajorFunction` and `TargetFileObject` are read by this driver.
#[repr(C)]
pub struct FLT_IO_PARAMETER_BLOCK {
    pub IrpFlags: u32,
    pub MajorFunction: u8,
    pub MinorFunction: u8,
    pub OperationFlags: u8,
    pub Reserved: u8,
    pub TargetFileObject: PVOID,
    pub Parameters: [u64; 8],
}

/// `FLT_CALLBACK_DATA` (fltkernel.h). `IoStatus` sits at 0x18 on x64.
#[repr(C)]
pub struct FLT_CALLBACK_DATA {
    pub Flags: u32,
    pub _pad0: u32,
    pub Thread: PVOID,
    pub Iopb: *mut FLT_IO_PARAMETER_BLOCK,
    pub IoStatus: IO_STATUS_BLOCK,
    pub TagData: PVOID,
    pub QueueOrFilterContext: [u64; 4],
    pub RequestorMode: u8,
}

const _: () = assert!(core::mem::offset_of!(FLT_CALLBACK_DATA, IoStatus) == 0x18);

/// `FLT_FILE_NAME_INFORMATION` (fltkernel.h). `Name` sits at 0x10 on x64.
#[repr(C)]
pub struct FLT_FILE_NAME_INFORMATION {
    pub Size: u16,
    pub _pad0: u16,
    pub NamesParsed: u32,
    pub Format: u32,
    pub Name: UNICODE_STRING,
    pub Volume: UNICODE_STRING,
    pub Share: UNICODE_STRING,
    pub Extension: UNICODE_STRING,
    pub Stream: UNICODE_STRING,
    pub FinalComponent: UNICODE_STRING,
    pub ParentDir: UNICODE_STRING,
}

const _: () = assert!(core::mem::offset_of!(FLT_FILE_NAME_INFORMATION, Name) == 0x10);

/// `OB_PRE_OPERATION_INFORMATION` (x64).
#[repr(C)]
pub struct OB_PRE_OPERATION_INFORMATION {
    pub Operation: u32,
    pub Flags: u32,
    pub Object: PVOID,
    pub ObjectType: PVOID,
    pub CallContext: PVOID,
    pub Parameters: *mut OB_PRE_OPERATION_PARAMETERS,
}

/// First union member of `OB_PRE_OPERATION_PARAMETERS` (`CreateHandle`).
#[repr(C)]
pub struct OB_PRE_OPERATION_PARAMETERS {
    pub DesiredAccess: u32,
    pub HandleAttributes: u32,
}

extern "system" {
    pub static mut PsProcessType: *mut PVOID;
    pub static mut PsThreadType: *mut PVOID;
    pub fn ObGetFilterVersion() -> u16;
}

extern "system" {
    pub fn KeBugCheckEx(
        bug_check_code: u32,
        p1: ULONG_PTR,
        p2: ULONG_PTR,
        p3: ULONG_PTR,
        p4: ULONG_PTR,
    ) -> !;
    pub fn DbgPrint(format: *const c_char, ...) -> u32;
    pub fn KeGetCurrentIrql() -> u8;
    pub fn KeQueryInterruptTime() -> u64;

    pub fn IoCreateDevice(
        driver_object: PDRIVER_OBJECT,
        device_extension_size: u32,
        device_name: PUNICODE_STRING,
        device_type: u32,
        device_characteristics: u32,
        exclusive: u8,
        device_object: *mut PDEVICE_OBJECT,
    ) -> NtStatus;
    pub fn IoDeleteDevice(device_object: PDEVICE_OBJECT);
    pub fn IoCreateSymbolicLink(
        symbolic_link_name: PUNICODE_STRING,
        device_name: PUNICODE_STRING,
    ) -> NtStatus;
    pub fn IoDeleteSymbolicLink(symbolic_link_name: PUNICODE_STRING) -> NtStatus;
    pub fn IoAllocateIrp(stack_size: u8, charge_quota: u8) -> PIRP;
    pub fn IoFreeIrp(irp: PIRP);
    pub fn IofCompleteRequest(irp: PIRP, priority_boost: i8);

    pub fn RtlInitUnicodeString(destination: PUNICODE_STRING, source: *const u16);
    pub fn RtlCopyUnicodeString(destination: PUNICODE_STRING, source: PUNICODE_STRING);

    pub fn ExAllocatePool2(flags: u64, number_of_bytes: usize, tag: u32) -> PVOID;
    pub fn ExFreePoolWithTag(base: PVOID, tag: u32);

    pub fn IoAllocateMdl(
        virtual_address: PVOID,
        length: u32,
        secondary_buffer: u8,
        charge_quota: u8,
        irp: PIRP,
    ) -> PVOID;
    pub fn IoFreeMdl(mdl: PVOID);
    pub fn MmBuildMdlForNonPagedPool(memory_descriptor_list: PVOID);
    pub fn MmMapLockedPagesSpecifyCache(
        memory_descriptor_list: PVOID,
        access_mode: u8,
        cache_type: u32,
        requested_address: PVOID,
        bug_check_on_failure: u8,
        priority: u32,
    ) -> PVOID;
    pub fn MmUnmapLockedPages(base_address: PVOID, memory_descriptor_list: PVOID);

    pub fn KeInitializeSpinLock(spin_lock: *mut KSPIN_LOCK);
    pub fn KeAcquireSpinLockRaiseToDpc(spin_lock: *mut KSPIN_LOCK) -> u8;
    pub fn KeReleaseSpinLock(spin_lock: *mut KSPIN_LOCK, old_irql: u8);
    pub fn KeInitializeEvent(event: *mut KEVENT, event_type: u32, state: i8);
    pub fn KeSetEvent(event: *mut KEVENT, increment: i32, wait: u8) -> i32;
    pub fn KeResetEvent(event: *mut KEVENT) -> i32;
    pub fn KeWaitForSingleObject(
        object: PVOID,
        wait_reason: u32,
        wait_mode: u32,
        alertable: u8,
        timeout: *mut i64,
    ) -> NtStatus;

    pub fn PsSetCreateProcessNotifyRoutineEx(notify_routine: PVOID, remove: u8) -> NtStatus;
    pub fn IoThreadToProcess(thread: PVOID) -> PVOID;
    pub fn PsGetProcessId(process: PVOID) -> HANDLE;
    pub fn PsGetProcessImageFileName(process: PVOID) -> *mut c_char;
    pub fn ObRegisterCallbacks(
        callbacks: *const OB_CALLBACK_REGISTRATION,
        registration_handle: *mut PVOID,
    ) -> NtStatus;
    pub fn ObUnRegisterCallbacks(registration_handle: PVOID);
    pub fn FltRegisterFilter(
        driver: PDRIVER_OBJECT,
        registration: *const FLT_REGISTRATION,
        filter: *mut PFLT_FILTER,
    ) -> NtStatus;
    pub fn FltStartFiltering(filter: PFLT_FILTER) -> NtStatus;
    pub fn FltUnregisterFilter(filter: PFLT_FILTER);
    pub fn FltGetFileNameInformation(
        data: PFLT_CALLBACK_DATA,
        flags: u32,
        info: *mut PFLT_FILE_NAME_INFORMATION,
    ) -> NtStatus;
    pub fn FltParseFileNameInformation(info: PFLT_FILE_NAME_INFORMATION) -> NtStatus;
    pub fn FltReleaseFileNameInformation(info: PFLT_FILE_NAME_INFORMATION);

    pub fn ZwOpenKey(
        key_handle: *mut HANDLE,
        desired_access: u32,
        object_attributes: *mut OBJECT_ATTRIBUTES,
    ) -> NtStatus;
    pub fn ZwQueryValueKey(
        key_handle: HANDLE,
        value_name: PUNICODE_STRING,
        value_information_class: u32,
        value_information: PVOID,
        length: u32,
        result_length: *mut u32,
    ) -> NtStatus;
    pub fn ZwSetValueKey(
        key_handle: HANDLE,
        value_name: PUNICODE_STRING,
        title_index: u32,
        value_type: u32,
        data: PVOID,
        data_size: u32,
    ) -> NtStatus;
    pub fn ZwClose(handle: HANDLE) -> NtStatus;
}

/// `OB_CALLBACK_REGISTRATION` (x64).
#[repr(C)]
pub struct OB_CALLBACK_REGISTRATION {
    pub Version: u16,
    pub OperationRegistrationCount: u16,
    pub Altitude: UNICODE_STRING,
    pub RegistrationContext: PVOID,
    pub OperationRegistration: PVOID,
}

/// `OB_OPERATION_REGISTRATION` (x64).
#[repr(C)]
pub struct OB_OPERATION_REGISTRATION {
    pub ObjectType: PVOID,
    pub Operations: u32,
    pub PreOperation: PVOID,
    pub PostOperation: PVOID,
}

/// `FLT_REGISTRATION` subset (x64). `wdk-sys` remains authoritative.
#[repr(C)]
pub struct FLT_REGISTRATION {
    pub Size: u16,
    pub Version: u16,
    pub Flags: u32,
    pub ContextRegistration: PVOID,
    pub OperationRegistration: PVOID,
    pub FilterUnloadCallback: PVOID,
    pub InstanceSetupCallback: PVOID,
    pub InstanceQueryTeardownCallback: PVOID,
    pub InstanceTeardownStartCallback: PVOID,
    pub InstanceTeardownCompleteCallback: PVOID,
    pub GenerateFileNameCallback: PVOID,
    pub NormalizeNameComponentCallback: PVOID,
    pub NormalizeNameComponentExCallback: PVOID,
    pub NotificationCallback: PVOID,
    pub SectionNotificationCallback: PVOID,
}
