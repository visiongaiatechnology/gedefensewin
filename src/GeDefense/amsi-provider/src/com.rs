// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
//! Minimal COM in-process server: `IClassFactory` + `IAntimalwareProvider`.
//! Reference counting is overflow/underflow-checked and object destruction is
//! the only place that frees memory or decrements the unload counters.

use crate::ffi::{
    guid_equals, IAntimalwareProviderVtbl, IClassFactoryVtbl, BOOL, CLASS_E_NOAGGREGATION,
    E_NOINTERFACE, E_POINTER, HRESULT, IID_IANTIMALWAREPROVIDER, IID_ICLASSFACTORY, IID_IUNKNOWN,
    LPWSTR, S_OK,
};
use crate::{factory_object_created, factory_object_destroyed, provider_object_created};
use crate::{provider_object_destroyed, scan, strings};
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

#[repr(C)]
struct Provider {
    vtbl: *const IAntimalwareProviderVtbl,
    refs: AtomicU32,
}

#[repr(C)]
struct ClassFactory {
    vtbl: *const IClassFactoryVtbl,
    refs: AtomicU32,
}

// SAFETY: the vtables are immutable static function-pointer tables.
static PROVIDER_VTBL: IAntimalwareProviderVtbl = IAntimalwareProviderVtbl {
    query_interface: provider_query_interface,
    add_ref: provider_add_ref,
    release: provider_release,
    scan: provider_scan,
    close_session: provider_close_session,
    display_name: provider_display_name,
};

static CLASS_FACTORY_VTBL: IClassFactoryVtbl = IClassFactoryVtbl {
    query_interface: factory_query_interface,
    add_ref: factory_add_ref,
    release: factory_release,
    create_instance: factory_create_instance,
    lock_server: factory_lock_server,
};

fn create_provider() -> *mut c_void {
    let provider = Box::new(Provider {
        vtbl: &PROVIDER_VTBL,
        refs: AtomicU32::new(1),
    });
    provider_object_created();
    Box::into_raw(provider) as *mut c_void
}

/// Creates the class factory and writes it to `object`.
///
/// # Safety
/// `interface_id` must be a valid GUID pointer and `object` non-null or null
/// (null is rejected with E_POINTER).
pub(crate) unsafe fn create_class_factory(
    interface_id: &crate::ffi::Guid,
    object: *mut *mut c_void,
) -> HRESULT {
    if object.is_null() {
        return E_POINTER;
    }
    // SAFETY: null-checked above.
    unsafe {
        *object = core::ptr::null_mut();
    }
    if !guid_equals(interface_id, &IID_IUNKNOWN) && !guid_equals(interface_id, &IID_ICLASSFACTORY) {
        return E_NOINTERFACE;
    }
    let factory = Box::new(ClassFactory {
        vtbl: &CLASS_FACTORY_VTBL,
        refs: AtomicU32::new(1),
    });
    factory_object_created();
    // SAFETY: valid out pointer.
    unsafe {
        *object = Box::into_raw(factory) as *mut c_void;
    }
    S_OK
}

/// Test-only accessor for the vtable layout assertions in lib.rs.
#[cfg(test)]
pub(crate) fn provider_vtable_for_test() -> &'static IAntimalwareProviderVtbl {
    &PROVIDER_VTBL
}

// ---------------------------------------------------------------------------
// IAntimalwareProvider implementation
// ---------------------------------------------------------------------------

unsafe extern "system" fn provider_query_interface(
    this: *mut c_void,
    interface_id: *const crate::ffi::Guid,
    object: *mut *mut c_void,
) -> HRESULT {
    if this.is_null() || interface_id.is_null() || object.is_null() {
        return E_POINTER;
    }
    // SAFETY: null-checked above.
    unsafe {
        *object = core::ptr::null_mut();
        let wanted = &*interface_id;
        if !guid_equals(wanted, &IID_IUNKNOWN) && !guid_equals(wanted, &IID_IANTIMALWAREPROVIDER) {
            return E_NOINTERFACE;
        }
        provider_add_ref(this);
        *object = this;
    }
    S_OK
}

unsafe extern "system" fn provider_add_ref(this: *mut c_void) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: this points to a live Provider for the duration of the call.
    let provider = unsafe { &*(this as *const Provider) };
    provider
        .refs
        .fetch_add(1, Ordering::SeqCst)
        .saturating_add(1)
}

unsafe extern "system" fn provider_release(this: *mut c_void) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: this points to a live Provider for the duration of the call.
    let provider = unsafe { &*(this as *const Provider) };
    let previous = provider
        .refs
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
            current.checked_sub(1)
        });
    match previous {
        // Err means the reference count was already zero: never free twice.
        Err(_) => 0,
        Ok(previous) => {
            if previous == 1 {
                // SAFETY: last reference, pointer came from Box::into_raw above.
                unsafe {
                    drop(Box::from_raw(this as *mut Provider));
                }
                provider_object_destroyed();
                0
            } else {
                previous - 1
            }
        }
    }
}

unsafe extern "system" fn provider_scan(
    _this: *mut c_void,
    stream: *mut c_void,
    result: *mut i32,
) -> HRESULT {
    // SAFETY: forwarded contract documented on scan::provider_scan.
    unsafe { scan::provider_scan(stream, result) }
}

unsafe extern "system" fn provider_close_session(_this: *mut c_void, _session: u64) {
    // The provider is stateless: the broker records the AMSI session id per
    // request and keeps no cross-request state, so there is nothing to release.
}

unsafe extern "system" fn provider_display_name(
    _this: *mut c_void,
    display_name: *mut LPWSTR,
) -> HRESULT {
    // SAFETY: forwarded contract documented on strings::alloc_display_name.
    unsafe { strings::alloc_display_name(display_name) }
}

// ---------------------------------------------------------------------------
// IClassFactory implementation
// ---------------------------------------------------------------------------

unsafe extern "system" fn factory_query_interface(
    this: *mut c_void,
    interface_id: *const crate::ffi::Guid,
    object: *mut *mut c_void,
) -> HRESULT {
    if this.is_null() || interface_id.is_null() || object.is_null() {
        return E_POINTER;
    }
    // SAFETY: null-checked above.
    unsafe {
        *object = core::ptr::null_mut();
        let wanted = &*interface_id;
        if !guid_equals(wanted, &IID_IUNKNOWN) && !guid_equals(wanted, &IID_ICLASSFACTORY) {
            return E_NOINTERFACE;
        }
        factory_add_ref(this);
        *object = this;
    }
    S_OK
}

unsafe extern "system" fn factory_add_ref(this: *mut c_void) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: this points to a live ClassFactory for the duration of the call.
    let factory = unsafe { &*(this as *const ClassFactory) };
    factory
        .refs
        .fetch_add(1, Ordering::SeqCst)
        .saturating_add(1)
}

unsafe extern "system" fn factory_release(this: *mut c_void) -> u32 {
    if this.is_null() {
        return 0;
    }
    // SAFETY: this points to a live ClassFactory for the duration of the call.
    let factory = unsafe { &*(this as *const ClassFactory) };
    let previous = factory
        .refs
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
            current.checked_sub(1)
        });
    match previous {
        Err(_) => 0,
        Ok(previous) => {
            if previous == 1 {
                // SAFETY: last reference, pointer came from Box::into_raw above.
                unsafe {
                    drop(Box::from_raw(this as *mut ClassFactory));
                }
                factory_object_destroyed();
                0
            } else {
                previous - 1
            }
        }
    }
}

unsafe extern "system" fn factory_create_instance(
    _this: *mut c_void,
    outer: *mut c_void,
    interface_id: *const crate::ffi::Guid,
    object: *mut *mut c_void,
) -> HRESULT {
    if interface_id.is_null() || object.is_null() {
        return E_POINTER;
    }
    // SAFETY: null-checked above.
    unsafe {
        *object = core::ptr::null_mut();
    }
    if !outer.is_null() {
        return CLASS_E_NOAGGREGATION;
    }
    // SAFETY: interface_id is non-null and valid per COM caller contract.
    let wanted = unsafe { &*interface_id };
    if !guid_equals(wanted, &IID_IUNKNOWN) && !guid_equals(wanted, &IID_IANTIMALWAREPROVIDER) {
        return E_NOINTERFACE;
    }
    let provider = create_provider();
    // SAFETY: valid out pointer.
    unsafe {
        *object = provider;
    }
    S_OK
}

unsafe extern "system" fn factory_lock_server(_this: *mut c_void, _lock: BOOL) -> HRESULT {
    // Locking the server is a no-op: the DLL owns no lifetime state beyond the
    // reference counters that already drive DllCanUnloadNow.
    S_OK
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::{CoTaskMemFree, AMSI_RESULT_CLEAN, IID_ICLASSFACTORY};

    #[repr(C)]
    struct FactoryView {
        vtbl: *const IClassFactoryVtbl,
        refs: AtomicU32,
    }

    #[repr(C)]
    struct ProviderView {
        vtbl: *const IAntimalwareProviderVtbl,
        refs: AtomicU32,
    }

    #[test]
    fn class_factory_contract_and_refcounts() {
        let _guard = crate::TEST_OBJECT_GUARD
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut object: *mut c_void = core::ptr::null_mut();
        // SAFETY: valid out pointer and IID references.
        let result = unsafe { create_class_factory(&IID_ICLASSFACTORY, &mut object) };
        assert_eq!(result, S_OK);
        assert!(!object.is_null());
        let factory = object as *mut FactoryView;
        // SAFETY: create_class_factory returned a live factory.
        unsafe {
            let vtbl = &*(*factory).vtbl;
            let mut same: *mut c_void = core::ptr::null_mut();
            assert_eq!(
                (vtbl.query_interface)(object, &IID_ICLASSFACTORY, &mut same),
                S_OK
            );
            assert_eq!(same, object);
            let mut provider: *mut c_void = core::ptr::null_mut();
            assert_eq!(
                (vtbl.create_instance)(
                    object,
                    core::ptr::null_mut(),
                    &IID_IANTIMALWAREPROVIDER,
                    &mut provider
                ),
                S_OK
            );
            // Aggregation is not supported.
            let mut rejected: *mut c_void = core::ptr::null_mut();
            assert_eq!(
                (vtbl.create_instance)(
                    object,
                    core::ptr::null_mut(),
                    &IID_IANTIMALWAREPROVIDER,
                    &mut rejected
                ),
                S_OK
            );
            assert!(!rejected.is_null());
            let mut aggregated: *mut c_void = core::ptr::null_mut();
            let aggregation = (vtbl.create_instance)(
                object,
                core::ptr::NonNull::<c_void>::dangling().as_ptr(),
                &IID_IANTIMALWAREPROVIDER,
                &mut aggregated,
            );
            assert_eq!(aggregation, CLASS_E_NOAGGREGATION);
            // Each provider starts at one reference and releasing it frees it.
            // The releases must use the provider vtable, never the factory one.
            let provider_view = rejected as *mut ProviderView;
            let provider_vtbl = &*(*provider_view).vtbl;
            assert_eq!((provider_vtbl.release)(provider), 0);
            assert_eq!((provider_vtbl.release)(rejected), 0);
            // QueryInterface above added one reference, so two releases are
            // required before the factory object is freed.
            assert_eq!((vtbl.release)(object), 1);
            assert_eq!((vtbl.release)(object), 0);
        }
    }

    #[test]
    fn provider_query_interface_and_release_are_safe() {
        let _guard = crate::TEST_OBJECT_GUARD
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut factory_ptr: *mut c_void = core::ptr::null_mut();
        // SAFETY: valid out pointer and static IID.
        unsafe {
            let result = create_class_factory(&IID_IUNKNOWN, &mut factory_ptr);
            assert_eq!(result, S_OK);
            let factory = factory_ptr as *mut FactoryView;
            let factory_vtbl = &*(*factory).vtbl;
            let mut provider_ptr: *mut c_void = core::ptr::null_mut();
            assert_eq!(
                (factory_vtbl.create_instance)(
                    factory_ptr,
                    core::ptr::null_mut(),
                    &IID_IANTIMALWAREPROVIDER,
                    &mut provider_ptr
                ),
                S_OK
            );
            let provider = &*(provider_ptr as *const Provider);
            let vtbl = &*provider.vtbl;
            let mut unknown: *mut c_void = core::ptr::null_mut();
            assert_eq!(
                (vtbl.query_interface)(provider_ptr, &IID_IUNKNOWN, &mut unknown),
                S_OK
            );
            assert_eq!(unknown, provider_ptr);
            let mut unsupported: *mut c_void = core::ptr::NonNull::<c_void>::dangling().as_ptr();
            assert_eq!(
                (vtbl.query_interface)(provider_ptr, &IID_ICLASSFACTORY, &mut unsupported),
                E_NOINTERFACE
            );
            assert!(unsupported.is_null());
            // QueryInterface above already produced a second reference.
            assert_eq!((vtbl.add_ref)(provider_ptr), 3);
            assert_eq!((vtbl.release)(provider_ptr), 2);
            assert_eq!((vtbl.release)(provider_ptr), 1);
            assert_eq!((vtbl.release)(provider_ptr), 0);
            // Null-pointer hardening.
            assert_eq!((vtbl.release)(core::ptr::null_mut()), 0);
            assert_eq!((vtbl.add_ref)(core::ptr::null_mut()), 0);
            assert_eq!((factory_vtbl.release)(factory_ptr), 0);
        }
    }

    #[test]
    fn scan_entry_fails_open_clean() {
        let _guard = crate::TEST_OBJECT_GUARD
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut factory_ptr: *mut c_void = core::ptr::null_mut();
        // SAFETY: valid out pointer and IIDs.
        unsafe {
            assert_eq!(create_class_factory(&IID_IUNKNOWN, &mut factory_ptr), S_OK);
            let factory = factory_ptr as *mut FactoryView;
            let factory_vtbl = &*(*factory).vtbl;
            let mut provider_ptr: *mut c_void = core::ptr::null_mut();
            assert_eq!(
                (factory_vtbl.create_instance)(
                    factory_ptr,
                    core::ptr::null_mut(),
                    &IID_IANTIMALWAREPROVIDER,
                    &mut provider_ptr
                ),
                S_OK
            );
            let provider = &*(provider_ptr as *const Provider);
            let vtbl = &*provider.vtbl;
            let mut result = -1i32;
            assert_eq!(
                (vtbl.scan)(provider_ptr, core::ptr::null_mut(), &mut result),
                S_OK
            );
            assert_eq!(result, AMSI_RESULT_CLEAN);
            let mut display: *mut u16 = core::ptr::null_mut();
            assert_eq!((vtbl.display_name)(provider_ptr, &mut display), S_OK);
            assert!(!display.is_null());
            CoTaskMemFree(display as *mut c_void);
            (vtbl.close_session)(provider_ptr, 7);
            assert_eq!((vtbl.release)(provider_ptr), 0);
            assert_eq!((factory_vtbl.release)(factory_ptr), 0);
        }
    }
}
