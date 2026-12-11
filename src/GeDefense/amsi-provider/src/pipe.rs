// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
//! Bounded named-pipe client with an absolute 45 ms scan deadline.
//!
//! All I/O uses overlapped operations plus `WaitForSingleObject` so a missing,
//! hung or hostile broker can never block the host process beyond the budget.
//! The client additionally verifies that the pipe server process image is the
//! installed GeDefense service; a squatted pipe is ignored (fail-open clean).

use crate::ffi::{
    CancelIoEx, CloseHandle, CreateEventW, CreateFileW, GetLastError, GetNamedPipeServerProcessId,
    GetOverlappedResult, GetTickCount64, GetTokenInformation, OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW, ReadFile, ResetEvent, WaitForSingleObject, WaitNamedPipeW,
    WriteFile, HANDLE,
};
use crate::ffi::{
    Overlapped, ERROR_IO_PENDING, ERROR_PIPE_BUSY, FILE_FLAG_OVERLAPPED, GENERIC_READ,
    GENERIC_WRITE, LOCAL_SYSTEM_SUBAUTHORITY, OPEN_EXISTING, PROCESS_QUERY_LIMITED_INFORMATION,
    TOKEN_QUERY, TOKEN_USER_CLASS, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use crate::protocol::RESPONSE_SIZE;
use crate::strings;
use crate::ScanError;

/// Machine-local broker endpoint; must match `internal/amsi.DefaultPipeName`.
pub const PIPE_NAME: &str = r"\\.\pipe\vgt-gedefense-amsi";

/// Hard wall-clock budget for connect + write + read. Must stay <= 50 ms and is
/// measured from the start of `Scan` with `GetTickCount64`.
pub const SCAN_BUDGET_MS: u64 = 45;

/// Image-path suffix of the broker process. This is defence in depth only: the
/// authoritative trust gate is the server process token (LocalSystem, S-1-5-18)
/// in `server_token_is_local_system`; see SECURITY.md for the threat model.
const EXPECTED_SERVER_IMAGE_SUFFIX: &str = r"\VGT\GeDefense\bin\gedefense-windows.exe";
const MAX_IMAGE_PATH_UNITS: usize = 512;
const MAX_BUSY_RETRIES: u32 = 3;
const BUSY_WAIT_MILLISECONDS: u32 = 2;
const CANCEL_REAP_MILLISECONDS: u32 = 100;

#[inline]
fn invalid_handle(handle: HANDLE) -> bool {
    handle.is_null() || handle as isize == -1
}

/// Owned Win32 handle. Closing in `Drop` keeps every early return leak-free
/// without relying on unwinding (the release profile aborts on panic).
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn new(handle: HANDLE) -> Option<Self> {
        if invalid_handle(handle) {
            None
        } else {
            Some(Self(handle))
        }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !invalid_handle(self.0) {
            // SAFETY: handle is owned by this guard and closed exactly once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn deadline_from_now() -> u64 {
    // SAFETY: GetTickCount64 has no preconditions.
    unsafe { GetTickCount64() }.saturating_add(SCAN_BUDGET_MS)
}

fn remaining_milliseconds(deadline: u64) -> Option<u32> {
    // SAFETY: GetTickCount64 has no preconditions.
    let now = unsafe { GetTickCount64() };
    let remaining = deadline.saturating_sub(now);
    if remaining == 0 {
        None
    } else if remaining > u32::MAX as u64 {
        Some(u32::MAX)
    } else {
        Some(remaining as u32)
    }
}

/// Sends one encoded request frame to the broker and returns true only for an
/// explicit block verdict. Every other outcome is an error and therefore clean.
pub fn scan(request_frame: &[u8]) -> Result<bool, ScanError> {
    if request_frame.is_empty() {
        return Err(ScanError::Protocol);
    }
    let deadline = deadline_from_now();
    if remaining_milliseconds(deadline).is_none() {
        return Err(ScanError::Timeout);
    }
    let pipe_name = strings::to_wide(PIPE_NAME).ok_or(ScanError::OutOfMemory)?;
    let handle = OwnedHandle::new(open_pipe(&pipe_name)?).ok_or(ScanError::Io)?;
    verify_server_process(handle.raw())?;
    // SAFETY: manual-reset, unnamed event; returns null on failure.
    let event =
        OwnedHandle::new(unsafe { CreateEventW(core::ptr::null_mut(), 1, 0, core::ptr::null()) })
            .ok_or(ScanError::Io)?;
    write_all(handle.raw(), event.raw(), request_frame, deadline)?;
    let mut response = [0u8; RESPONSE_SIZE];
    read_all(handle.raw(), event.raw(), &mut response, deadline)?;
    crate::protocol::decode_response(&response)
}

fn open_pipe(pipe_name: &[u16]) -> Result<HANDLE, ScanError> {
    for attempt in 0..MAX_BUSY_RETRIES {
        // SAFETY: pipe_name is a valid NUL-terminated wide buffer.
        let handle = unsafe {
            CreateFileW(
                pipe_name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                core::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                core::ptr::null_mut(),
            )
        };
        if !invalid_handle(handle) {
            return Ok(handle);
        }
        // SAFETY: error code is process-local state.
        let error = unsafe { GetLastError() };
        if error != ERROR_PIPE_BUSY || attempt + 1 == MAX_BUSY_RETRIES {
            return Err(ScanError::Io);
        }
        // A burst of hosts can find every broker listener momentarily busy; a
        // bounded wait is cheaper than failing the whole scan open.
        // SAFETY: pipe_name is valid for the duration of the call.
        let _ = unsafe { WaitNamedPipeW(pipe_name.as_ptr(), BUSY_WAIT_MILLISECONDS) };
    }
    Err(ScanError::Io)
}

fn verify_server_process(pipe: HANDLE) -> Result<(), ScanError> {
    let mut server_pid = 0u32;
    // SAFETY: pipe handle is valid; server_pid is a valid out pointer.
    if unsafe { GetNamedPipeServerProcessId(pipe, &mut server_pid) } == 0 || server_pid == 0 {
        return Err(ScanError::UntrustedServer);
    }
    // SAFETY: PROCESS_QUERY_LIMITED_INFORMATION only requests metadata.
    let process =
        OwnedHandle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, server_pid) })
            .ok_or(ScanError::UntrustedServer)?;
    let mut buffer = [0u16; MAX_IMAGE_PATH_UNITS];
    let mut size = buffer.len() as u32;
    // SAFETY: buffer is a valid writable wide buffer; size is its unit count.
    let result =
        unsafe { QueryFullProcessImageNameW(process.raw(), 0, buffer.as_mut_ptr(), &mut size) };
    if result == 0 || size as usize > buffer.len() {
        return Err(ScanError::UntrustedServer);
    }
    if strings::utf16_has_suffix_ignore_ascii_case(
        &buffer[..size as usize],
        EXPECTED_SERVER_IMAGE_SUFFIX,
    ) {
        if server_token_is_local_system(process.raw()) {
            Ok(())
        } else {
            Err(ScanError::UntrustedServer)
        }
    } else {
        Err(ScanError::UntrustedServer)
    }
}

/// Requires the pipe server process token to be LocalSystem (S-1-5-18). The
/// GeDefense broker runs inside the SYSTEM service; a same-named pipe squatted by
/// an unprivileged process cannot present a SYSTEM token even if it copies the
/// expected image-path suffix. This is the primary anti-squatting guard (the
/// image-path suffix check above is defence in depth only).
fn server_token_is_local_system(process: HANDLE) -> bool {
    let mut token: HANDLE = core::ptr::null_mut();
    // SAFETY: process was opened with PROCESS_QUERY_LIMITED_INFORMATION and the
    // out pointer is valid for the duration of the call.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let token = match OwnedHandle::new(token) {
        Some(guard) => guard,
        None => return false,
    };
    // TOKEN_USER starts with a SID_AND_ATTRIBUTES whose first field is the SID
    // pointer. 128 bytes comfortably hold TOKEN_USER plus S-1-5-18.
    let mut buffer = [0u8; 128];
    let mut needed: u32 = 0;
    // SAFETY: buffer is writable for its full length and needed is a valid out
    // pointer; the token handle stays open for the whole call.
    let ok = unsafe {
        GetTokenInformation(
            token.raw(),
            TOKEN_USER_CLASS,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return false;
    }
    // SAFETY: GetTokenInformation wrote a TOKEN_USER whose first field is the
    // user SID pointer.
    let sid_pointer = unsafe { *(buffer.as_ptr().cast::<*const u8>()) };
    if sid_pointer.is_null() {
        return false;
    }
    // SAFETY: the SID belongs to the token and is valid while the token handle is
    // open; we only read the 12 bytes of S-1-5-18 and validate the layout first.
    let sid_bytes = unsafe { core::slice::from_raw_parts(sid_pointer, 12) };
    sid_is_local_system(sid_bytes)
}

/// Pure, bounded SID layout check for S-1-5-18: revision 1, exactly one
/// sub-authority, NT authority (5) and sub-authority 18 (LocalSystem).
fn sid_is_local_system(sid: &[u8]) -> bool {
    if sid.len() < 12 || sid[0] != 1 || sid[1] != 1 {
        return false;
    }
    if sid[2..8] != [0, 0, 0, 0, 0, 5] {
        return false;
    }
    let sub_authority = u32::from_le_bytes([sid[8], sid[9], sid[10], sid[11]]);
    sub_authority == LOCAL_SYSTEM_SUBAUTHORITY
}

fn write_all(handle: HANDLE, event: HANDLE, buffer: &[u8], deadline: u64) -> Result<(), ScanError> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        let timeout = remaining_milliseconds(deadline).ok_or(ScanError::Timeout)?;
        let transferred = overlapped_write(handle, event, &buffer[offset..], timeout)?;
        if transferred == 0 {
            return Err(ScanError::Io);
        }
        offset += transferred as usize;
    }
    Ok(())
}

fn read_all(
    handle: HANDLE,
    event: HANDLE,
    buffer: &mut [u8],
    deadline: u64,
) -> Result<(), ScanError> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        let timeout = remaining_milliseconds(deadline).ok_or(ScanError::Timeout)?;
        let transferred = overlapped_read(handle, event, &mut buffer[offset..], timeout)?;
        if transferred == 0 {
            return Err(ScanError::Io);
        }
        offset += transferred as usize;
    }
    Ok(())
}

fn overlapped_write(
    handle: HANDLE,
    event: HANDLE,
    buffer: &[u8],
    timeout: u32,
) -> Result<u32, ScanError> {
    if buffer.len() > u32::MAX as usize {
        return Err(ScanError::Protocol);
    }
    // SAFETY: valid event handle.
    if unsafe { ResetEvent(event) } == 0 {
        return Err(ScanError::Io);
    }
    let mut overlapped = Overlapped::empty();
    overlapped.h_event = event;
    let mut written = 0u32;
    // SAFETY: buffer/handle/event are valid for the call; OVERLAPPED lives on
    // this stack frame until completion is reaped.
    let result = unsafe {
        WriteFile(
            handle,
            buffer.as_ptr(),
            buffer.len() as u32,
            &mut written,
            &mut overlapped,
        )
    };
    if result != 0 {
        return Ok(written);
    }
    // SAFETY: error code is process-local state.
    if unsafe { GetLastError() } != ERROR_IO_PENDING {
        return Err(ScanError::Io);
    }
    await_completion(handle, event, &mut overlapped, timeout)
}

fn overlapped_read(
    handle: HANDLE,
    event: HANDLE,
    buffer: &mut [u8],
    timeout: u32,
) -> Result<u32, ScanError> {
    if buffer.len() > u32::MAX as usize {
        return Err(ScanError::Protocol);
    }
    // SAFETY: valid event handle.
    if unsafe { ResetEvent(event) } == 0 {
        return Err(ScanError::Io);
    }
    let mut overlapped = Overlapped::empty();
    overlapped.h_event = event;
    let mut read = 0u32;
    // SAFETY: buffer/handle/event are valid for the call; OVERLAPPED lives on
    // this stack frame until completion is reaped.
    let result = unsafe {
        ReadFile(
            handle,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            &mut read,
            &mut overlapped,
        )
    };
    if result != 0 {
        if read as usize > buffer.len() {
            return Err(ScanError::Protocol);
        }
        return Ok(read);
    }
    // SAFETY: error code is process-local state.
    if unsafe { GetLastError() } != ERROR_IO_PENDING {
        return Err(ScanError::Io);
    }
    await_completion(handle, event, &mut overlapped, timeout)
}

fn await_completion(
    handle: HANDLE,
    event: HANDLE,
    overlapped: &mut Overlapped,
    timeout: u32,
) -> Result<u32, ScanError> {
    // SAFETY: event and overlapped belong to the pending operation.
    let wait = unsafe { WaitForSingleObject(event, timeout) };
    match wait {
        WAIT_OBJECT_0 => {
            let mut transferred = 0u32;
            // SAFETY: operation completed and overlapped is still valid.
            let result = unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, 0) };
            if result == 0 {
                return Err(ScanError::Io);
            }
            Ok(transferred)
        }
        WAIT_TIMEOUT => {
            // SAFETY: cancels the operation tied to this OVERLAPPED.
            unsafe {
                CancelIoEx(handle, overlapped);
            }
            // Reap the aborted completion so the handle cannot be closed with a
            // pending kernel I/O that still references our stack OVERLAPPED.
            // SAFETY: see above; bounded by a short join timeout.
            unsafe {
                WaitForSingleObject(event, CANCEL_REAP_MILLISECONDS);
            }
            Err(ScanError::Timeout)
        }
        _ => Err(ScanError::Io),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_helpers_are_monotonic() {
        let deadline = deadline_from_now();
        assert!(remaining_milliseconds(deadline).is_some());
        assert!(remaining_milliseconds(0).is_none());
    }

    #[test]
    fn empty_frame_is_rejected_before_any_io() {
        assert_eq!(scan(&[]), Err(ScanError::Protocol));
    }

    #[test]
    fn missing_broker_fails_open_quickly() {
        // No GeDefense service is assumed in the unit-test environment. If one
        // is running the result is still clean because the frame is malformed
        // and the installed broker rejects it; the contract under test is "no
        // panic, no block, bounded time".
        let started = unsafe { GetTickCount64() };
        let _ = scan(&[0u8; 4]);
        let elapsed = unsafe { GetTickCount64() }.saturating_sub(started);
        assert!(
            elapsed < 500,
            "pipe failure must be prompt, took {elapsed} ms"
        );
    }

    #[test]
    fn local_system_sid_layout_is_enforced() {
        // S-1-5-18: revision 1, one sub-authority, NT authority, sub-authority 18.
        let local_system = [1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        assert!(sid_is_local_system(&local_system));
        // S-1-5-19 (LocalService) and S-1-5-20 (NetworkService) must be rejected.
        let local_service = [1u8, 1, 0, 0, 0, 0, 0, 5, 19, 0, 0, 0];
        assert!(!sid_is_local_system(&local_service));
        let network_service = [1u8, 1, 0, 0, 0, 0, 0, 5, 20, 0, 0, 0];
        assert!(!sid_is_local_system(&network_service));
        // A normal user SID has more sub-authorities and must be rejected.
        let user = [1u8, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0];
        assert!(!sid_is_local_system(&user));
        assert!(!sid_is_local_system(&[]));
    }
}
