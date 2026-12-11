// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
//! `IAntimalwareProvider::Scan` implementation: reads a bounded AMSI stream
//! snapshot, encodes one broker request and maps an explicit block verdict to
//! `AMSI_RESULT_DETECTED`. Everything is fail-open clean.

use crate::ffi::{
    IAmsiStream, AMSI_ATTRIBUTE_APP_NAME, AMSI_ATTRIBUTE_CONTENT_ADDRESS,
    AMSI_ATTRIBUTE_CONTENT_NAME, AMSI_ATTRIBUTE_CONTENT_SIZE, AMSI_ATTRIBUTE_SESSION,
    AMSI_RESULT_CLEAN, AMSI_RESULT_DETECTED, E_POINTER, HRESULT, S_OK,
};
use crate::{pipe, protocol, strings};
use core::ffi::c_void;

/// Maximum content snippet forwarded to the broker (hard ceiling, matches the
/// Go broker's MAX_CONTENT_BYTES).
pub const MAX_SNIPPET_BYTES: usize = 64 * 1024;
const APP_NAME_BUFFER_BYTES: usize = 512;
const CONTENT_NAME_BUFFER_BYTES: usize = 1024;

/// Provider `Scan` implementation.
///
/// # Safety
/// `result`, when non-null, must point to writable `AMSI_RESULT` storage. When
/// `stream` is non-null it must implement the SDK `IAmsiStream` vtable.
pub unsafe fn provider_scan(stream: *mut c_void, result: *mut i32) -> HRESULT {
    if result.is_null() {
        return E_POINTER;
    }
    // SAFETY: null-checked above.
    unsafe {
        *result = AMSI_RESULT_CLEAN;
    }
    if stream.is_null() {
        return S_OK;
    }
    let request = match unsafe { build_request(stream) } {
        Ok(Some(request)) => request,
        Ok(None) | Err(()) => return S_OK,
    };
    if let Ok(true) = pipe::scan(&request) {
        // SAFETY: null-checked above.
        unsafe {
            *result = AMSI_RESULT_DETECTED;
        }
    }
    S_OK
}

/// Builds the wire frame for one stream. Returns `Ok(None)` when the host offers
/// no scannable content (this is a clean, non-error outcome).
///
/// # Safety
/// `stream` must implement `IAmsiStream` and live for the duration of the call.
unsafe fn build_request(stream: *mut c_void) -> Result<Option<Vec<u8>>, ()> {
    let session = unsafe { read_attribute_u64(stream, AMSI_ATTRIBUTE_SESSION) }.unwrap_or(0);
    let content_size = match unsafe { read_attribute_u64(stream, AMSI_ATTRIBUTE_CONTENT_SIZE) } {
        Ok(size) => size,
        Err(()) => return Ok(None),
    };
    if content_size == 0 {
        return Ok(None);
    }
    let wanted = if content_size > MAX_SNIPPET_BYTES as u64 {
        MAX_SNIPPET_BYTES as u32
    } else {
        content_size as u32
    };
    let snippet = unsafe { read_snippet(stream, wanted, content_size) };
    if snippet.is_empty() {
        return Ok(None);
    }
    let app_name = unsafe {
        read_name_attribute(
            stream,
            AMSI_ATTRIBUTE_APP_NAME,
            APP_NAME_BUFFER_BYTES,
            protocol::MAX_APP_NAME_BYTES,
        )
    };
    let content_name = unsafe {
        read_name_attribute(
            stream,
            AMSI_ATTRIBUTE_CONTENT_NAME,
            CONTENT_NAME_BUFFER_BYTES,
            protocol::MAX_CONTENT_NAME_BYTES,
        )
    };
    match protocol::encode_request(session, content_size, &app_name, &content_name, &snippet) {
        Ok(frame) => Ok(Some(frame)),
        Err(_) => Ok(None),
    }
}

/// # Safety
/// `stream` must implement `IAmsiStream`.
unsafe fn get_attribute(stream: *mut c_void, attribute: u32, buffer: &mut [u8]) -> Result<u32, ()> {
    if buffer.is_empty() || buffer.len() > u32::MAX as usize {
        return Err(());
    }
    // SAFETY: stream carries the AMSI vtable by contract.
    let stream_interface = unsafe { &*(stream as *const IAmsiStream) };
    let vtbl = stream_interface.vtbl;
    if vtbl.is_null() {
        return Err(());
    }
    let mut returned = 0u32;
    // SAFETY: vtable entry and buffer are valid; returned is a local out value.
    let result = unsafe {
        ((*vtbl).get_attribute)(
            stream,
            attribute,
            buffer.len() as u32,
            buffer.as_mut_ptr(),
            &mut returned,
        )
    };
    if result < 0 || returned as usize > buffer.len() {
        return Err(());
    }
    Ok(returned)
}

/// # Safety
/// `stream` must implement `IAmsiStream`.
unsafe fn read_attribute_u64(stream: *mut c_void, attribute: u32) -> Result<u64, ()> {
    let mut buffer = [0u8; 8];
    let returned = unsafe { get_attribute(stream, attribute, &mut buffer) }?;
    if returned < 8 {
        return Err(());
    }
    Ok(u64::from_le_bytes(buffer))
}

/// # Safety
/// `stream` must implement `IAmsiStream`.
unsafe fn read_name_attribute(
    stream: *mut c_void,
    attribute: u32,
    buffer_bytes: usize,
    maximum_output: usize,
) -> Vec<u8> {
    let mut buffer = [0u8; CONTENT_NAME_BUFFER_BYTES];
    let limit = buffer_bytes.min(buffer.len());
    let returned = match unsafe { get_attribute(stream, attribute, &mut buffer[..limit]) } {
        Ok(returned) => returned,
        Err(()) => return Vec::new(),
    };
    strings::utf16le_to_utf8(&buffer[..returned as usize], maximum_output)
}

/// Reads the content snippet. `IAmsiStream::Read` is preferred (it is the
/// on-demand path), with a single bounded copy from `CONTENT_ADDRESS` as the
/// documented fallback from amsi.idl.
///
/// # Safety
/// `stream` must implement `IAmsiStream`. When the address fallback is used the
/// host guarantees `CONTENT_ADDRESS` points to at least `CONTENT_SIZE` bytes as
/// required by the AMSI contract; the copy length is still hard-bounded.
unsafe fn read_snippet(stream: *mut c_void, wanted: u32, content_size: u64) -> Vec<u8> {
    let wanted = wanted as usize;
    let mut buffer: Vec<u8> = Vec::new();
    if buffer.try_reserve_exact(wanted).is_err() {
        return Vec::new();
    }
    buffer.resize(wanted, 0);
    // SAFETY: stream carries the AMSI vtable by contract.
    let stream_interface = unsafe { &*(stream as *const IAmsiStream) };
    let vtbl = stream_interface.vtbl;
    if !vtbl.is_null() {
        let mut read = 0u32;
        // SAFETY: vtable entry, buffer and out value are valid.
        let result =
            unsafe { ((*vtbl).read)(stream, 0, wanted as u32, buffer.as_mut_ptr(), &mut read) };
        if result >= 0 && read as usize <= buffer.len() {
            buffer.truncate(read as usize);
            if !buffer.is_empty() {
                return buffer;
            }
        }
    }
    // Fallback: optional CONTENT_ADDRESS attribute.
    let address = match unsafe { read_attribute_u64(stream, AMSI_ATTRIBUTE_CONTENT_ADDRESS) } {
        Ok(address) => address,
        Err(()) => return Vec::new(),
    };
    if address == 0 {
        return Vec::new();
    }
    let copy_length = if content_size > wanted as u64 {
        wanted
    } else {
        content_size as usize
    };
    if copy_length == 0 || copy_length > MAX_SNIPPET_BYTES {
        return Vec::new();
    }
    let mut fallback: Vec<u8> = Vec::new();
    if fallback.try_reserve_exact(copy_length).is_err() {
        return Vec::new();
    }
    fallback.resize(copy_length, 0);
    // SAFETY: AMSI contract guarantees the pointer references CONTENT_SIZE
    // bytes; we copy at most MAX_SNIPPET_BYTES.
    unsafe {
        core::ptr::copy_nonoverlapping(address as *const u8, fallback.as_mut_ptr(), copy_length);
    }
    fallback
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::{IAmsiStreamVtbl, E_INVALIDARG, E_NOTIMPL, IID_IUNKNOWN, S_OK};
    use crate::protocol::decode_request_frame;
    use core::sync::atomic::{AtomicU32, Ordering};

    #[derive(PartialEq, Eq)]
    enum ReadBehavior {
        Normal,
        NotImplemented,
    }

    #[repr(C)]
    struct FakeStream {
        vtbl: *const IAmsiStreamVtbl,
        content: Vec<u8>,
        app_name: Vec<u16>,
        content_name: Vec<u16>,
        session: u64,
        read_behavior: ReadBehavior,
    }

    static FAKE_READ_CALLS: AtomicU32 = AtomicU32::new(0);

    unsafe extern "system" fn fake_query_interface(
        _this: *mut c_void,
        _iid: *const crate::ffi::Guid,
        _object: *mut *mut c_void,
    ) -> HRESULT {
        crate::ffi::E_NOINTERFACE
    }

    unsafe extern "system" fn fake_add_ref(_this: *mut c_void) -> u32 {
        1
    }

    unsafe extern "system" fn fake_release(_this: *mut c_void) -> u32 {
        0
    }

    unsafe extern "system" fn fake_get_attribute(
        this: *mut c_void,
        attribute: u32,
        data_size: u32,
        data: *mut u8,
        ret_data: *mut u32,
    ) -> HRESULT {
        if this.is_null() || data.is_null() || ret_data.is_null() {
            return E_POINTER;
        }
        // SAFETY: this points to a live FakeStream for the duration of the call.
        let fake = unsafe { &mut *(this as *mut FakeStream) };
        match attribute {
            AMSI_ATTRIBUTE_CONTENT_SIZE => {
                write_u64(fake.content.len() as u64, data, ret_data);
                S_OK
            }
            AMSI_ATTRIBUTE_CONTENT_ADDRESS => {
                write_u64(fake.content.as_ptr() as u64, data, ret_data);
                S_OK
            }
            AMSI_ATTRIBUTE_SESSION => {
                write_u64(fake.session, data, ret_data);
                S_OK
            }
            AMSI_ATTRIBUTE_APP_NAME => copy_wide(&fake.app_name, data_size, data, ret_data),
            AMSI_ATTRIBUTE_CONTENT_NAME => copy_wide(&fake.content_name, data_size, data, ret_data),
            _ => E_INVALIDARG,
        }
    }

    unsafe extern "system" fn fake_read(
        this: *mut c_void,
        position: u64,
        size: u32,
        buffer: *mut u8,
        read_size: *mut u32,
    ) -> HRESULT {
        if this.is_null() || buffer.is_null() || read_size.is_null() {
            return E_POINTER;
        }
        // SAFETY: this points to a live FakeStream for the duration of the call.
        let fake = unsafe { &mut *(this as *mut FakeStream) };
        FAKE_READ_CALLS.fetch_add(1, Ordering::SeqCst);
        if fake.read_behavior == ReadBehavior::NotImplemented {
            return E_NOTIMPL;
        }
        let start = match usize::try_from(position) {
            Ok(start) => start,
            Err(_) => return E_INVALIDARG,
        };
        if start > fake.content.len() {
            return E_INVALIDARG;
        }
        let available = fake.content.len() - start;
        let copy_length = (size as usize).min(available);
        // SAFETY: destination has room for copy_length bytes by contract.
        unsafe {
            core::ptr::copy_nonoverlapping(fake.content.as_ptr().add(start), buffer, copy_length);
            *read_size = copy_length as u32;
        }
        S_OK
    }

    fn write_u64(value: u64, data: *mut u8, ret_data: *mut u32) {
        // SAFETY: caller guarantees an 8-byte buffer.
        unsafe {
            core::ptr::copy_nonoverlapping(value.to_le_bytes().as_ptr(), data, 8);
            *ret_data = 8;
        }
    }

    fn copy_wide(units: &[u16], data_size: u32, data: *mut u8, ret_data: *mut u32) -> HRESULT {
        let needed = (units.len() + 1) * 2;
        if needed > data_size as usize {
            return E_INVALIDARG;
        }
        // SAFETY: caller guarantees data_size bytes of writable storage.
        unsafe {
            for (index_marker, unit) in units.iter().enumerate() {
                let bytes = unit.to_le_bytes();
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), data.add(index_marker * 2), 2);
            }
            let terminator = [0u8; 2];
            core::ptr::copy_nonoverlapping(terminator.as_ptr(), data.add(units.len() * 2), 2);
            *ret_data = needed as u32;
        }
        S_OK
    }

    static FAKE_VTBL: IAmsiStreamVtbl = IAmsiStreamVtbl {
        query_interface: fake_query_interface,
        add_ref: fake_add_ref,
        release: fake_release,
        get_attribute: fake_get_attribute,
        read: fake_read,
    };

    fn fake_request(content: &[u8], read_behavior: ReadBehavior) -> (Box<FakeStream>, *mut c_void) {
        let mut stream = Box::new(FakeStream {
            vtbl: &FAKE_VTBL,
            content: content.to_vec(),
            app_name: "powershell.exe".encode_utf16().collect(),
            content_name: "script.ps1".encode_utf16().collect(),
            session: 0x1122_3344_5566_7788,
            read_behavior,
        });
        let pointer = (&mut *stream) as *mut FakeStream as *mut c_void;
        (stream, pointer)
    }

    #[test]
    fn build_request_matches_go_wire_format() {
        FAKE_READ_CALLS.store(0, Ordering::SeqCst);
        let payload = b"Get-ChildItem";
        let (_stream, pointer) = fake_request(payload, ReadBehavior::Normal);
        // SAFETY: pointer refers to the live boxed FakeStream.
        let frame = unsafe { build_request(pointer) }
            .expect("ok")
            .expect("frame");
        let decoded = decode_request_frame(&frame).expect("decode");
        assert_eq!(decoded.session_id, 0x1122_3344_5566_7788);
        assert_eq!(decoded.content, payload.to_vec());
        assert_eq!(decoded.app_name, b"powershell.exe".to_vec());
        assert_eq!(decoded.content_name, b"script.ps1".to_vec());
        assert_eq!(decoded.content_size, payload.len() as u64);
        assert!(!decoded.truncated);
        assert_eq!(FAKE_READ_CALLS.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn content_is_truncated_to_hard_ceiling() {
        let payload = vec![b'A'; MAX_SNIPPET_BYTES + 4096];
        let (_stream, pointer) = fake_request(&payload, ReadBehavior::Normal);
        // SAFETY: pointer refers to the live boxed FakeStream.
        let frame = unsafe { build_request(pointer) }
            .expect("ok")
            .expect("frame");
        let decoded = decode_request_frame(&frame).expect("decode");
        assert_eq!(decoded.content.len(), MAX_SNIPPET_BYTES);
        assert_eq!(decoded.content_size, payload.len() as u64);
        assert!(decoded.truncated);
    }

    #[test]
    fn read_not_implemented_falls_back_to_content_address() {
        let payload = b"IEX payload";
        let (_stream, pointer) = fake_request(payload, ReadBehavior::NotImplemented);
        // SAFETY: pointer refers to the live boxed FakeStream.
        let frame = unsafe { build_request(pointer) }
            .expect("ok")
            .expect("frame");
        let decoded = decode_request_frame(&frame).expect("decode");
        assert_eq!(decoded.content, payload.to_vec());
    }

    #[test]
    fn missing_content_is_a_clean_non_error() {
        let (_stream, pointer) = fake_request(b"", ReadBehavior::Normal);
        // SAFETY: pointer refers to the live boxed FakeStream.
        assert!(unsafe { build_request(pointer) }.expect("ok").is_none());
    }

    #[test]
    fn provider_scan_is_fail_open_without_broker() {
        let (_stream, pointer) = fake_request(b"Get-ChildItem", ReadBehavior::Normal);
        let mut result = -1i32;
        // SAFETY: valid out pointer and live fake stream.
        let hr = unsafe { provider_scan(pointer, &mut result) };
        assert_eq!(hr, S_OK);
        assert_eq!(result, AMSI_RESULT_CLEAN);
        // Null result pointer is a programming error and rejected.
        // SAFETY: passing null explicitly exercises the guard.
        assert_eq!(
            unsafe { provider_scan(pointer, core::ptr::null_mut()) },
            E_POINTER
        );
        // SAFETY: null stream is fail-open clean.
        let mut second = -1i32;
        assert_eq!(
            unsafe { provider_scan(core::ptr::null_mut(), &mut second) },
            S_OK
        );
        assert_eq!(second, AMSI_RESULT_CLEAN);
        let iid: crate::ffi::Guid = IID_IUNKNOWN;
        assert_eq!(iid.data1, 0);
    }
}
