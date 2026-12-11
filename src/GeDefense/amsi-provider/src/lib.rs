// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
//! VGT GeDefense AMSI provider (`VgtAmsiProvider.dll`).
//!
//! A zero-dependency, hand-declared Win32/COM in-process server that implements
//! the Windows AMSI `IAntimalwareProvider` interface:
//!
//! ```text
//! DllGetClassObject  -> IClassFactory -> IAntimalwareProvider
//! IAntimalwareProvider::Scan(IAmsiStream*, AMSI_RESULT*)
//! IAntimalwareProvider::CloseSession(ULONGLONG)
//! IAntimalwareProvider::DisplayName(LPWSTR*)
//! ```
//!
//! Design constraints (see README.md for the full interface/security dossier):
//!
//! * The DLL runs inside an untrusted host process. It only extracts a bounded
//!   snippet (<= 64 KiB) plus metadata and forwards a compact binary request to
//!   the GeDefense broker over a named pipe. It performs no evaluation, no file
//!   or registry I/O and no process creation.
//! * Every failure path (missing broker, timeout, malformed response, untrusted
//!   pipe server) returns `AMSI_RESULT_CLEAN` so a host process is never frozen
//!   or blocked by provider availability. The broker is the trust boundary.
//! * The whole scan has a hard wall-clock budget of 45 ms (<= the 50 ms
//!   requirement) enforced with overlapped I/O and absolute deadlines.
//! * No `unwrap`, no `panic!`, no allocation without a bound; the release
//!   profile uses `panic = "abort"` so no unwinding can cross the FFI boundary.
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::all)]
// Win32 type names use the SDK spelling on purpose; renaming HRESULT/HANDLE
// would make the hand-written FFI harder to audit against the headers.
#![allow(clippy::upper_case_acronyms)]

mod com;
mod ffi;
mod pipe;
mod protocol;
mod scan;
mod strings;

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

use ffi::{
    guid_equals, CLASS_E_CLASSNOTAVAILABLE, DLL_PROCESS_ATTACH, E_POINTER, HANDLE, HRESULT,
    S_FALSE, S_OK,
};

/// Any non-blocking failure mode of the provider. All of them end in
/// `AMSI_RESULT_CLEAN`; they exist to keep the code explicit and testable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanError {
    /// The 45 ms scan budget was exhausted.
    Timeout,
    /// A Win32 call failed or the broker pipe was unavailable.
    Io,
    /// A peer frame violated the wire contract.
    Protocol,
    /// A bounded buffer allocation was refused.
    OutOfMemory,
    /// The pipe server process is not the installed GeDefense service.
    UntrustedServer,
}

static PROVIDER_OBJECTS: AtomicU32 = AtomicU32::new(0);
static FACTORY_OBJECTS: AtomicU32 = AtomicU32::new(0);

/// Tests that create COM objects serialize on this guard so the global
/// `DllCanUnloadNow` counters are observed deterministically under cargo's
/// parallel test runner.
#[cfg(test)]
pub(crate) static TEST_OBJECT_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[inline]
pub(crate) fn provider_object_created() {
    PROVIDER_OBJECTS.fetch_add(1, Ordering::SeqCst);
}

#[inline]
pub(crate) fn provider_object_destroyed() {
    PROVIDER_OBJECTS.fetch_sub(1, Ordering::SeqCst);
}

#[inline]
pub(crate) fn factory_object_created() {
    FACTORY_OBJECTS.fetch_add(1, Ordering::SeqCst);
}

#[inline]
pub(crate) fn factory_object_destroyed() {
    FACTORY_OBJECTS.fetch_sub(1, Ordering::SeqCst);
}

/// Standard COM in-process server entry point. `rsrc`/`rclsid` pointers are
/// validated and never dereferenced before the null checks.
///
/// # Safety
/// Called by COM (`ole32!CoGetClassObject`); all pointer arguments must be
/// valid for the duration of the call or null.
#[no_mangle]
pub unsafe extern "system" fn DllGetClassObject(
    class_id: *const ffi::Guid,
    interface_id: *const ffi::Guid,
    object: *mut *mut c_void,
) -> HRESULT {
    if class_id.is_null() || interface_id.is_null() || object.is_null() {
        return E_POINTER;
    }
    // SAFETY: all three pointers were checked for null above.
    unsafe {
        *object = core::ptr::null_mut();
        if !guid_equals(&*class_id, &ffi::PROVIDER_CLSID) {
            return CLASS_E_CLASSNOTAVAILABLE;
        }
        com::create_class_factory(&*interface_id, object)
    }
}

/// COM unload decision. The module stays loaded while any factory or provider
/// object is alive, which keeps `DllCanUnloadNow` consistent with `AddRef`.
#[no_mangle]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    if PROVIDER_OBJECTS.load(Ordering::SeqCst) == 0 && FACTORY_OBJECTS.load(Ordering::SeqCst) == 0 {
        S_OK
    } else {
        S_FALSE
    }
}

/// Optional loader entry point. Only thread-attach notifications are disabled;
/// there is no global initialisation (all state is per-object and bounded).
///
/// # Safety
/// Called by the Windows loader with a valid module handle.
#[no_mangle]
pub unsafe extern "system" fn DllMain(module: HANDLE, reason: u32, _reserved: HANDLE) -> i32 {
    if reason == DLL_PROCESS_ATTACH && !module.is_null() {
        // SAFETY: loader guarantees a valid module handle for the duration.
        unsafe {
            let _ = ffi::DisableThreadLibraryCalls(module);
        }
    }
    ffi::WIN32_TRUE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::{
        CoTaskMemFree, IAmsiStream, IAmsiStreamVtbl, IAntimalwareProviderVtbl, AMSI_RESULT_CLEAN,
        E_NOINTERFACE, IID_IANTIMALWAREPROVIDER, IID_ICLASSFACTORY, IID_IUNKNOWN, PROVIDER_CLSID,
    };
    use core::ffi::c_void;

    #[repr(C)]
    struct FactoryObject {
        vtbl: *const ffi::IClassFactoryVtbl,
        refs: AtomicU32,
    }

    #[repr(C)]
    struct ProviderObject {
        vtbl: *const IAntimalwareProviderVtbl,
        refs: AtomicU32,
    }

    #[test]
    fn com_contract_is_consistent() {
        let _guard = TEST_OBJECT_GUARD
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // No other object-creating test can run while this guard is held.
        assert_eq!(PROVIDER_OBJECTS.load(Ordering::SeqCst), 0);
        assert_eq!(FACTORY_OBJECTS.load(Ordering::SeqCst), 0);
        assert_eq!(DllCanUnloadNow(), S_OK);
        let read_ptr: *const ffi::Guid = &PROVIDER_CLSID;
        let wrong = ffi::Guid::new(1, 2, 3, [4, 5, 6, 7, 8, 9, 10, 11]);
        let mut object: *mut c_void = core::ptr::null_mut();
        // Unknown CLSID must not be served.
        // SAFETY: all pointers reference valid stack/static memory.
        unsafe {
            let result = DllGetClassObject(&wrong, &IID_IUNKNOWN, &mut object);
            assert_eq!(result, CLASS_E_CLASSNOTAVAILABLE);
            assert!(object.is_null());
            let result = DllGetClassObject(read_ptr, &IID_IUNKNOWN, core::ptr::null_mut());
            assert_eq!(result, E_POINTER);
            let result = DllGetClassObject(read_ptr, &IID_IUNKNOWN, &mut object);
            assert_eq!(result, S_OK);
            assert!(!object.is_null());
        }
        assert_eq!(DllCanUnloadNow(), S_FALSE);
        let factory = object as *mut FactoryObject;
        // SAFETY: DllGetClassObject returned a live IClassFactory.
        unsafe {
            let vtbl = &*(*factory).vtbl;
            let mut provider: *mut c_void = core::ptr::null_mut();
            let result = (vtbl.create_instance)(
                factory as *mut c_void,
                core::ptr::null_mut(),
                &IID_IANTIMALWAREPROVIDER,
                &mut provider,
            );
            assert_eq!(result, S_OK);
            assert!(!provider.is_null());
            // Unsupported interface on CreateInstance must be rejected.
            let mut other: *mut c_void = core::ptr::null_mut();
            let result = (vtbl.create_instance)(
                factory as *mut c_void,
                core::ptr::null_mut(),
                &IID_ICLASSFACTORY,
                &mut other,
            );
            assert_eq!(result, E_NOINTERFACE);
            assert!(other.is_null());
            // Null stream/result handling: null result is E_POINTER, null
            // stream is fail-open CLEAN.
            let provider_object = provider as *mut ProviderObject;
            let provider_vtbl = &*(*provider_object).vtbl;
            assert_eq!(
                (provider_vtbl.scan)(provider, core::ptr::null_mut(), core::ptr::null_mut()),
                E_POINTER
            );
            let mut amsi_result = -1i32;
            let null_stream: *mut c_void = core::ptr::null_mut();
            assert_eq!(
                (provider_vtbl.scan)(provider, null_stream, &mut amsi_result),
                S_OK
            );
            assert_eq!(amsi_result, AMSI_RESULT_CLEAN);
            (provider_vtbl.close_session)(provider, 42);
            // DisplayName must return a CoTaskMem-allocated wide string.
            let mut display: *mut u16 = core::ptr::null_mut();
            assert_eq!((provider_vtbl.display_name)(provider, &mut display), S_OK);
            assert!(!display.is_null());
            let first = *display;
            assert!(first >= 0x20);
            CoTaskMemFree(display as *mut c_void);
            // Release both objects and prove the module reports unloadable.
            assert_eq!((provider_vtbl.release)(provider), 0);
            assert_eq!((vtbl.release)(factory as *mut c_void), 0);
        }
        assert_eq!(DllCanUnloadNow(), S_OK);
    }

    #[test]
    fn iantimalwareprovider_vtable_matches_sdk_order() {
        // Compile-time shape check: the vtable must contain exactly the two
        // IUnknown entries plus Scan, CloseSession and DisplayName in that
        // order (amsi.idl, MIDL_INTERFACE b2cabfe3-fe04-42b1-a5df-08d483d4d125).
        let vtable = com::provider_vtable_for_test();
        let function_count =
            core::mem::size_of_val(vtable) / core::mem::size_of::<unsafe extern "system" fn()>();
        assert_eq!(function_count, 6);
        assert_eq!(
            core::mem::size_of::<IAmsiStreamVtbl>(),
            5 * core::mem::size_of::<usize>()
        );
        assert_eq!(
            core::mem::size_of::<IAntimalwareProviderVtbl>(),
            6 * core::mem::size_of::<usize>()
        );
        let _stream_size = core::mem::size_of::<IAmsiStream>();
    }
}
