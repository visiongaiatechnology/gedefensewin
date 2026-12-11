// STATUS: PLATIN VGT SUPREME
//! Non-paged shared ring + blocking inverted-call bridge.
//!
//! # Direction of the two halves
//!
//! - **Kernel -> user mode:** the driver writes a bounded verdict request into
//!   the shared ring and signals `request_event`. The user-mode worker blocks in
//!   `IOCTL_WAIT_REQUEST`; it reads the request directly from the mapped ring.
//! - **User mode -> kernel:** the worker answers with
//!   `IOCTL_SUBMIT_VERDICT`; the driver stores the verdict in the ring header
//!   and signals `verdict_event`, which releases the synchronously waiting
//!   kernel thread.
//!
//! # Why no pending IRP queue
//!
//! A classic inverted call parks a pending IRP and completes it later. That
//! requires cancel-safe IRP queueing (cancel routine, IRP list, race windows)
//! which is the single highest BSOD-risk construct in a filter driver. This
//! design instead blocks the caller in the IOCTL with a hard timeout; the
//! user-mode worker is bounded and the fail-safe path is a cached verdict.
//! The hard 20-50 ms ceiling on the synchronous branch makes an OS-wide I/O
//! stall impossible even if the daemon hangs or restarts.
//!
//! # Memory safety
//!
//! The ring is NonPagedPoolNx, described by an MDL and mapped read/write into
//! the calling process once at registration. Sizes are computed with checked
//! arithmetic; every slot access is bounds-checked against `capacity`.

use core::ptr::{read_volatile, write_bytes, write_volatile};
use core::sync::atomic::{fence, Ordering};

use crate::config::{
    relative_timeout_100ns, MAX_IMAGE_PATH_UTF16_UNITS, POOL_TAG, PROTOCOL_VERSION,
    SHARED_RING_CAPACITY, SHARED_RING_SLOT_BYTES,
};
use crate::framework::{
    ExAllocatePool2, ExFreePoolWithTag, IoAllocateMdl, IoFreeMdl, KeInitializeEvent, KeResetEvent,
    KeSetEvent, KeWaitForSingleObject, MmBuildMdlForNonPagedPool, MmMapLockedPagesSpecifyCache,
    MmUnmapLockedPages, KEVENT, KWAIT_MODE_KERNEL, KWAIT_REASON_EXECUTIVE, MDL_MAPPING_NO_EXECUTE,
    MM_CACHED, NORMAL_PAGE_PRIORITY, NOTIFICATION_EVENT, POOL_FLAG_NON_PAGED,
    POOL_FLAG_UNINITIALIZED, PVOID, USER_MODE_ACCESS,
};
use crate::ntstatus::{
    nt_error, NtStatus, STATUS_BUFFER_TOO_SMALL, STATUS_DEVICE_NOT_READY,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_SUCCESS, STATUS_TIMEOUT,
    STATUS_UNSUCCESSFUL,
};

/// Ring magic "VGSR".
pub const RING_MAGIC: u32 = 0x5647_5352;
/// Fixed ring header size (bytes).
pub const BRIDGE_HEADER_BYTES: usize = 48;
/// One request slot (bytes).
pub const BRIDGE_SLOT_BYTES: usize = SHARED_RING_SLOT_BYTES;

/// Shared ring header. The user mode mapping starts at this struct.
#[repr(C)]
pub struct SharedRingHeader {
    pub Magic: u32,
    pub Version: u32,
    pub Capacity: u32,
    pub SlotBytes: u32,
    pub ProducerIndex: u32,
    pub ConsumerIndex: u32,
    pub DroppedRequests: u32,
    pub ReservedFlags: u32,
    pub VerdictSequence: u64,
    pub VerdictResult: u32,
    pub VerdictReason: u32,
}

const _: () = assert!(core::mem::size_of::<SharedRingHeader>() == BRIDGE_HEADER_BYTES);

/// One bounded verdict request published to user mode.
#[repr(C)]
pub struct VerdictRequestSlot {
    pub Sequence: u64,
    pub Kind: u32,
    pub Pid: u32,
    pub ImagePathUnits: u32,
    pub Reserved: u32,
    pub ImagePath: [u16; MAX_IMAGE_PATH_UTF16_UNITS],
}

const _: () = assert!(core::mem::size_of::<VerdictRequestSlot>() == BRIDGE_SLOT_BYTES);

/// Bridge state owned by the device extension (single instance).
pub struct Bridge {
    pool: PVOID,
    header: *mut SharedRingHeader,
    slots: *mut VerdictRequestSlot,
    mdl: PVOID,
    user_va: PVOID,
    bytes: usize,
    request_event: KEVENT,
    verdict_event: KEVENT,
    initialized: bool,
    next_sequence: u64,
}

impl Bridge {
    /// Constant initialiser for the device extension.
    pub const fn uninitialized() -> Self {
        Self {
            pool: core::ptr::null_mut(),
            header: core::ptr::null_mut(),
            slots: core::ptr::null_mut(),
            mdl: core::ptr::null_mut(),
            user_va: core::ptr::null_mut(),
            bytes: 0,
            request_event: KEVENT { Opaque: [0; 3] },
            verdict_event: KEVENT { Opaque: [0; 3] },
            initialized: false,
            next_sequence: 1,
        }
    }

    /// Allocates the ring and maps it into the current (user-mode installer)
    /// process. Must be called at PASSIVE_LEVEL in the context of the service.
    ///
    /// # Safety
    /// Caller guarantees PASSIVE_LEVEL and exclusive access to `self`.
    pub unsafe fn initialize(&mut self) -> NtStatus {
        if self.initialized {
            return STATUS_SUCCESS;
        }
        let slots_bytes = match (SHARED_RING_CAPACITY as usize).checked_mul(BRIDGE_SLOT_BYTES) {
            Some(value) => value,
            None => return STATUS_INSUFFICIENT_RESOURCES,
        };
        let bytes = match BRIDGE_HEADER_BYTES.checked_add(slots_bytes) {
            Some(value) if value <= u32::MAX as usize => value,
            _ => return STATUS_INSUFFICIENT_RESOURCES,
        };

        // SAFETY: bounded size, non-paged pool, kernel-owned lifetime.
        let pool = unsafe {
            ExAllocatePool2(
                POOL_FLAG_NON_PAGED | POOL_FLAG_UNINITIALIZED,
                bytes,
                POOL_TAG,
            )
        };
        if pool.is_null() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        // SAFETY: freshly allocated region of exactly `bytes`.
        unsafe { write_bytes(pool as *mut u8, 0, bytes) };

        // SAFETY: `pool` is a non-paged allocation of `bytes`; the header lives
        // at offset 0 and the slot array directly after it.
        let (header, slots) = unsafe {
            (
                pool as *mut SharedRingHeader,
                (pool as *mut u8).add(BRIDGE_HEADER_BYTES) as *mut VerdictRequestSlot,
            )
        };

        // SAFETY: fixed-size MDL over the non-paged allocation.
        let mdl = unsafe { IoAllocateMdl(pool, bytes as u32, 0, 0, core::ptr::null_mut()) };
        if mdl.is_null() {
            // SAFETY: pool was allocated above and is no longer referenced.
            unsafe { ExFreePoolWithTag(pool, POOL_TAG) };
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        // SAFETY: the MDL describes the non-paged pool allocation.
        unsafe { MmBuildMdlForNonPagedPool(mdl) };

        // SAFETY: mapping a non-paged MDL into the current process; failure is
        // handled by the cleanup path instead of a bug check.
        let user_va = unsafe {
            MmMapLockedPagesSpecifyCache(
                mdl,
                USER_MODE_ACCESS,
                MM_CACHED,
                core::ptr::null_mut(),
                0,
                NORMAL_PAGE_PRIORITY | MDL_MAPPING_NO_EXECUTE,
            )
        };
        if user_va.is_null() {
            // SAFETY: unwind exactly the resources created above.
            unsafe {
                IoFreeMdl(mdl);
                ExFreePoolWithTag(pool, POOL_TAG);
            }
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        // SAFETY: zeroed ring memory; volatile writes publish the header.
        unsafe {
            write_volatile(&mut (*header).Magic, RING_MAGIC);
            write_volatile(&mut (*header).Version, PROTOCOL_VERSION);
            write_volatile(&mut (*header).Capacity, SHARED_RING_CAPACITY);
            write_volatile(&mut (*header).SlotBytes, BRIDGE_SLOT_BYTES as u32);
            write_volatile(&mut (*header).ProducerIndex, 0);
            write_volatile(&mut (*header).ConsumerIndex, 0);
            write_volatile(&mut (*header).DroppedRequests, 0);
            write_volatile(&mut (*header).VerdictSequence, 0);
        }

        KeInitializeEvent(&mut self.request_event, NOTIFICATION_EVENT, 0);
        KeInitializeEvent(&mut self.verdict_event, NOTIFICATION_EVENT, 0);

        self.pool = pool;
        self.header = header;
        self.slots = slots;
        self.mdl = mdl;
        self.user_va = user_va;
        self.bytes = bytes;
        self.initialized = true;
        STATUS_SUCCESS
    }

    /// Tears the ring down idempotently.
    ///
    /// # Safety
    /// Caller guarantees PASSIVE_LEVEL and that no thread is inside
    /// `submit_request`/`await_verdict` anymore.
    pub unsafe fn shutdown(&mut self) {
        if !self.initialized {
            return;
        }
        self.initialized = false;
        // SAFETY: unwind in reverse creation order; the driver owns the MDL.
        unsafe {
            if !self.user_va.is_null() && !self.mdl.is_null() {
                MmUnmapLockedPages(self.user_va, self.mdl);
            }
            if !self.mdl.is_null() {
                IoFreeMdl(self.mdl);
            }
            if !self.pool.is_null() {
                ExFreePoolWithTag(self.pool, POOL_TAG);
            }
        }
        self.pool = core::ptr::null_mut();
        self.header = core::ptr::null_mut();
        self.slots = core::ptr::null_mut();
        self.mdl = core::ptr::null_mut();
        self.user_va = core::ptr::null_mut();
        self.bytes = 0;
    }

    /// Returns `(user_va, capacity, slot_bytes)` for `IOCTL_GET_BRIDGE`.
    ///
    /// # Safety
    /// Read-only access to the initialised bridge state.
    pub unsafe fn user_view(&self) -> (PVOID, u32, u32) {
        if !self.initialized {
            return (core::ptr::null_mut(), 0, 0);
        }
        (self.user_va, SHARED_RING_CAPACITY, BRIDGE_SLOT_BYTES as u32)
    }

    /// Publishes one request into the ring and signals the user-mode worker.
    ///
    /// # Safety
    /// `self` must be initialised and the caller must hold the bridge lock.
    pub unsafe fn submit_request(
        &mut self,
        kind: u32,
        pid: u32,
        image_path: &[u16],
    ) -> Result<u64, NtStatus> {
        if !self.initialized || self.header.is_null() || self.slots.is_null() {
            return Err(STATUS_DEVICE_NOT_READY);
        }
        if image_path.is_empty() || image_path.len() > MAX_IMAGE_PATH_UTF16_UNITS {
            return Err(STATUS_INVALID_PARAMETER);
        }

        // SAFETY: header/slots point into the live ring for `self.bytes`.
        let (producer, consumer) = unsafe {
            (
                read_volatile(&(*self.header).ProducerIndex),
                read_volatile(&(*self.header).ConsumerIndex),
            )
        };
        if producer.wrapping_sub(consumer) >= SHARED_RING_CAPACITY {
            // SAFETY: bounded counter update under the bridge lock.
            unsafe {
                let dropped = read_volatile(&(*self.header).DroppedRequests);
                write_volatile(&mut (*self.header).DroppedRequests, dropped.wrapping_add(1));
            }
            return Err(STATUS_BUFFER_TOO_SMALL);
        }

        let sequence = self.next_sequence;
        self.next_sequence = match sequence.checked_add(1) {
            Some(value) if value != 0 => value,
            _ => 1,
        };

        let slot_index = (producer as usize) & (SHARED_RING_CAPACITY as usize - 1);
        // SAFETY: slot_index < capacity and the pool is exactly sized.
        unsafe {
            let slot = self.slots.add(slot_index);
            write_volatile(&mut (*slot).Sequence, sequence);
            write_volatile(&mut (*slot).Kind, kind);
            write_volatile(&mut (*slot).Pid, pid);
            write_volatile(&mut (*slot).ImagePathUnits, image_path.len() as u32);
            write_volatile(&mut (*slot).Reserved, 0);
            for unit in (*slot).ImagePath.iter_mut() {
                *unit = 0;
            }
            for (index, unit) in image_path.iter().enumerate() {
                if let Some(target) = (*slot).ImagePath.get_mut(index) {
                    *target = *unit;
                }
            }
            fence(Ordering::Release);
            write_volatile(&mut (*self.header).ProducerIndex, producer.wrapping_add(1));
        }

        KeSetEvent(&mut self.request_event, 0, 0);
        Ok(sequence)
    }

    /// Waits for the user-mode verdict belonging to `sequence` with a hard
    /// timeout. Returns the verdict result (`1` allow, `2` deny).
    ///
    /// # Safety
    /// `self` must be initialised; caller must be at PASSIVE_LEVEL because the
    /// wait blocks the thread.
    pub unsafe fn await_verdict(
        &mut self,
        sequence: u64,
        timeout_ms: u64,
    ) -> Result<u32, NtStatus> {
        if !self.initialized || self.header.is_null() {
            return Err(STATUS_DEVICE_NOT_READY);
        }
        let mut timeout = match relative_timeout_100ns(timeout_ms) {
            Some(value) => value,
            None => return Err(STATUS_INVALID_PARAMETER),
        };

        // Fast path: verdict already arrived before the wait.
        // SAFETY: live ring header.
        if unsafe { read_volatile(&(*self.header).VerdictSequence) } == sequence {
            return unsafe { Ok(read_volatile(&(*self.header).VerdictResult)) };
        }
        KeResetEvent(&mut self.verdict_event);

        // Close the race between the reset and a verdict arriving now.
        // SAFETY: live ring header.
        if unsafe { read_volatile(&(*self.header).VerdictSequence) } == sequence {
            return unsafe { Ok(read_volatile(&(*self.header).VerdictResult)) };
        }

        // SAFETY: the KEVENT is initialised and lives in the bridge state.
        let status = unsafe {
            KeWaitForSingleObject(
                &mut self.verdict_event as *mut KEVENT as PVOID,
                KWAIT_REASON_EXECUTIVE,
                KWAIT_MODE_KERNEL,
                0,
                &mut timeout,
            )
        };
        if status == STATUS_TIMEOUT {
            return Err(STATUS_TIMEOUT);
        }
        if nt_error(status) {
            return Err(status);
        }
        // SAFETY: live ring header.
        let observed = unsafe { read_volatile(&(*self.header).VerdictSequence) };
        if observed != sequence {
            return Err(STATUS_UNSUCCESSFUL);
        }
        // SAFETY: live ring header.
        unsafe { Ok(read_volatile(&(*self.header).VerdictResult)) }
    }

    /// Stores the user-mode verdict and releases the waiting kernel thread.
    ///
    /// # Safety
    /// `self` must be initialised; caller must be at IRQL <= DISPATCH.
    pub unsafe fn complete_verdict(&mut self, sequence: u64, result: u32, reason: u32) -> NtStatus {
        if !self.initialized || self.header.is_null() {
            return STATUS_DEVICE_NOT_READY;
        }
        if sequence == 0 || (result != 1 && result != 2) {
            return STATUS_INVALID_PARAMETER;
        }
        // SAFETY: live ring header; publish payload before the sequence.
        unsafe {
            write_volatile(&mut (*self.header).VerdictResult, result);
            write_volatile(&mut (*self.header).VerdictReason, reason);
            fence(Ordering::Release);
            write_volatile(&mut (*self.header).VerdictSequence, sequence);
        }
        KeSetEvent(&mut self.verdict_event, 0, 0);
        STATUS_SUCCESS
    }

    /// Blocks the user-mode worker until the driver publishes a request (or the
    /// bounded poll timeout elapses). Returns `STATUS_TIMEOUT` as an
    /// informational "no request yet" result.
    ///
    /// # Safety
    /// `self` must be initialised and called at PASSIVE_LEVEL.
    pub unsafe fn wait_for_request(&mut self, timeout_ms: u64) -> NtStatus {
        if !self.initialized {
            return STATUS_DEVICE_NOT_READY;
        }
        let mut timeout = match relative_timeout_100ns(timeout_ms) {
            Some(value) => value,
            None => return STATUS_INVALID_PARAMETER,
        };
        // SAFETY: initialised KEVENT inside `self`.
        KeWaitForSingleObject(
            &mut self.request_event as *mut KEVENT as PVOID,
            KWAIT_REASON_EXECUTIVE,
            KWAIT_MODE_KERNEL,
            0,
            &mut timeout,
        )
    }

    /// Returns the ring generation bytes (diagnostics only).
    pub fn allocated_bytes(&self) -> usize {
        self.bytes
    }

    /// Reports whether the ring is mapped and owned by the driver.
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Counts published-but-unconsumed requests (volatile, advisory only).
    ///
    /// # Safety
    /// Read-only access to the live ring header.
    pub unsafe fn pending_requests(&self) -> u32 {
        if !self.initialized || self.header.is_null() {
            return 0;
        }
        // SAFETY: live ring header owned by the driver.
        let producer = unsafe { read_volatile(&(*self.header).ProducerIndex) };
        // SAFETY: same as above.
        let consumer = unsafe { read_volatile(&(*self.header).ConsumerIndex) };
        producer.wrapping_sub(consumer)
    }
}
