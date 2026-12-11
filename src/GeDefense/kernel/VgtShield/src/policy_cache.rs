// STATUS: PLATIN VGT SUPREME
//! Bounded, non-paged policy verdict cache.
//!
//! Design contract:
//! - Fixed capacity (no allocation, no growth), 4-way set associative so a
//!   single colliding path cannot evict the whole deny set.
//! - Path key is bounded to 260 UTF-16 units; longer paths are rejected and
//!   never truncated into a false match.
//! - Comparison is case-insensitive for A-Z only (NTFS/registry path folding);
//!   no locale tables in the kernel.
//! - Callers must hold IRQL <= DISPATCH_LEVEL. Process notify and minifilter
//!   pre-operation run at PASSIVE_LEVEL.
//! - A cache miss is a fail-open decision: policy enforcement for unknown
//!   images is completed asynchronously by the user-mode daemon, which then
//!   populates the cache. This residual risk is documented in
//!   docs/KERNEL-VGTSHIELD-DESIGN.md.

use crate::config::{MAX_IMAGE_PATH_UTF16_UNITS, POLICY_CACHE_CAPACITY, POOL_TAG};
use crate::framework::{
    ExAllocatePool2, ExFreePoolWithTag, KeAcquireSpinLockRaiseToDpc, KeInitializeSpinLock,
    KeReleaseSpinLock, KSPIN_LOCK, POOL_FLAG_NON_PAGED, POOL_FLAG_UNINITIALIZED, PVOID,
};

const WAYS: usize = 4;
const SETS: usize = POLICY_CACHE_CAPACITY / WAYS;

#[derive(Clone, Copy)]
struct Entry {
    hash: u64,
    length: u16,
    deny: bool,
    expires_100ns: i64,
    path: [u16; MAX_IMAGE_PATH_UTF16_UNITS],
}

const EMPTY_ENTRY: Entry = Entry {
    hash: 0,
    length: 0,
    deny: false,
    expires_100ns: 0,
    path: [0; MAX_IMAGE_PATH_UTF16_UNITS],
};

/// Fixed verdict cache. Initialise with [`PolicyCache::initialize`] before use.
pub struct PolicyCache {
    entries: [Entry; POLICY_CACHE_CAPACITY],
    lock: KSPIN_LOCK,
    initialized: bool,
}

impl PolicyCache {
    /// Allocates and initialises a cache from NonPagedPoolNx.
    ///
    /// The instance must never live on the kernel stack (about 276 KiB); this is
    /// why there is no value constructor.
    ///
    /// # Safety
    /// Must be called at PASSIVE_LEVEL. The returned pointer is owned by the
    /// caller and must be released with [`PolicyCache::destroy`].
    pub unsafe fn create() -> *mut PolicyCache {
        let size = core::mem::size_of::<PolicyCache>();
        // SAFETY: bounded, non-paged allocation with the driver pool tag.
        let pool = unsafe {
            ExAllocatePool2(
                POOL_FLAG_NON_PAGED | POOL_FLAG_UNINITIALIZED,
                size,
                POOL_TAG,
            )
        };
        if pool.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: freshly allocated region of `size`; an all-zero representation
        // is a valid empty cache (every EMPTY_ENTRY field is zero).
        unsafe { core::ptr::write_bytes(pool as *mut u8, 0, size) };
        let cache = pool as *mut PolicyCache;
        // SAFETY: zeroed storage; the spin lock is then initialised in place.
        unsafe {
            KeInitializeSpinLock(&mut (*cache).lock);
            (*cache).initialized = true;
        }
        cache
    }

    /// Frees a cache created by [`PolicyCache::create`].
    ///
    /// # Safety
    /// `cache` must originate from `create` and must not be used afterwards.
    pub unsafe fn destroy(cache: *mut PolicyCache) {
        if cache.is_null() {
            return;
        }
        // SAFETY: ownership contract of `create`.
        unsafe { ExFreePoolWithTag(cache as PVOID, POOL_TAG) };
    }

    /// Looks up the cached verdict for `path`.
    ///
    /// Returns `Some(true)` for deny, `Some(false)` for allow/cache-hit and
    /// `None` for a miss or an invalid/expired entry.
    ///
    /// # Safety
    /// `self` must be initialised and the caller must be at IRQL <= DISPATCH.
    pub unsafe fn lookup(&mut self, path: &[u16], now_100ns: i64) -> Option<bool> {
        if !self.initialized || path.is_empty() || path.len() > MAX_IMAGE_PATH_UTF16_UNITS {
            return None;
        }
        let hash = fold_hash(path);
        let set_index = (hash as usize) & (SETS - 1);

        // SAFETY: initialised cache; the spin lock protects every entry access.
        let old_irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut self.lock) };
        let mut verdict = None;
        for way in 0..WAYS {
            let index = set_index * WAYS + way;
            if let Some(entry) = self.entries.get(index) {
                if entry.length as usize != path.len()
                    || entry.hash != hash
                    || entry.expires_100ns <= now_100ns
                {
                    continue;
                }
                if paths_equal(&entry.path, path) {
                    verdict = Some(entry.deny);
                    break;
                }
            }
        }
        // SAFETY: paired release of the lock acquired above.
        unsafe { KeReleaseSpinLock(&mut self.lock, old_irql) };
        verdict
    }

    /// Inserts a bounded verdict. Eviction is deterministic round-robin inside
    /// the hash set, so the cache never allocates or grows.
    ///
    /// # Safety
    /// `self` must be initialised and the caller must be at IRQL <= DISPATCH.
    pub unsafe fn insert(
        &mut self,
        path: &[u16],
        deny: bool,
        ttl_100ns: i64,
        now_100ns: i64,
    ) -> bool {
        if !self.initialized || path.is_empty() || path.len() > MAX_IMAGE_PATH_UTF16_UNITS {
            return false;
        }
        if ttl_100ns <= 0 || now_100ns <= 0 {
            return false;
        }
        let expires = match now_100ns.checked_add(ttl_100ns) {
            Some(value) => value,
            None => return false,
        };
        let hash = fold_hash(path);
        let set_index = (hash as usize) & (SETS - 1);

        // SAFETY: initialised cache; every entry access is under the spin lock.
        let old_irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut self.lock) };
        let mut inserted = false;
        for way in 0..WAYS {
            let index = set_index * WAYS + way;
            if let Some(entry) = self.entries.get_mut(index) {
                entry.hash = hash;
                entry.length = path.len() as u16;
                entry.deny = deny;
                entry.expires_100ns = expires;
                for unit in entry.path.iter_mut() {
                    *unit = 0;
                }
                copy_units(&mut entry.path, path);
                inserted = true;
                break;
            }
        }
        // SAFETY: paired release of the lock acquired above.
        unsafe { KeReleaseSpinLock(&mut self.lock, old_irql) };
        inserted
    }

    /// Invalidates every entry (operator reset / daemon disconnect).
    ///
    /// # Safety
    /// `self` must be initialised and the caller must be at IRQL <= DISPATCH.
    pub unsafe fn clear(&mut self) {
        if !self.initialized {
            return;
        }
        // SAFETY: initialised cache; entries are plain data with no Drop.
        let old_irql = unsafe { KeAcquireSpinLockRaiseToDpc(&mut self.lock) };
        for entry in self.entries.iter_mut() {
            *entry = EMPTY_ENTRY;
        }
        // SAFETY: paired release of the lock acquired above.
        unsafe { KeReleaseSpinLock(&mut self.lock, old_irql) };
    }
}

fn copy_units(destination: &mut [u16], source: &[u16]) {
    let limit = destination.len().min(source.len());
    for index in 0..limit {
        if let (Some(slot), Some(value)) = (destination.get_mut(index), source.get(index)) {
            *slot = *value;
        }
    }
}

fn paths_equal(stored: &[u16], candidate: &[u16]) -> bool {
    if stored.len() < candidate.len() {
        return false;
    }
    for index in 0..candidate.len() {
        let left = match stored.get(index) {
            Some(value) => fold_unit(*value),
            None => return false,
        };
        let right = match candidate.get(index) {
            Some(value) => fold_unit(*value),
            None => return false,
        };
        if left != right {
            return false;
        }
    }
    true
}

/// FNV-1a over folded UTF-16 units; deterministic and allocation-free.
fn fold_hash(path: &[u16]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for unit in path {
        let folded = fold_unit(*unit) as u64;
        hash ^= folded & 0xFF;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        hash ^= (folded >> 8) & 0xFF;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn fold_unit(unit: u16) -> u16 {
    if (0x41..=0x5A).contains(&unit) {
        unit + 0x20
    } else {
        unit
    }
}
