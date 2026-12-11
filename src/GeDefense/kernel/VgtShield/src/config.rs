// STATUS: PLATIN VGT SUPREME
//! Cross-language ABI constants for VgtShield.sys.
//!
//! The Go side (`internal/kernel/protocol.go`) pins the same numeric values;
//! `internal/kernel` tests fail if either side drifts. A change requires a
//! protocol version bump in both places and a design-document update.

/// Wire protocol version for every IOCTL payload.
pub const PROTOCOL_VERSION: u32 = 1;

/// Vendor-private bug check code used by the panic handler only. Chosen outside
/// Microsoft-reserved sub-codes; it never appears in a healthy driver.
pub const BUGCHECK_CODE: u32 = 0xE2D0_0001;

/// IOCTL function codes (FILE_DEVICE_UNKNOWN 0x22, METHOD_BUFFERED 0).
pub const fn ctl_code(device_type: u32, function: u32, method: u32, access: u32) -> u32 {
    (device_type << 16) | (access << 14) | (function << 2) | method
}

pub const IOCTL_QUERY_STATUS: u32 = ctl_code(0x22, 0x801, 0, 0x0001);
pub const IOCTL_HEALTHY_ACK: u32 = ctl_code(0x22, 0x802, 0, 0x0002);
pub const IOCTL_WAIT_REQUEST: u32 = ctl_code(0x22, 0x803, 0, 0x0001);
pub const IOCTL_SUBMIT_VERDICT: u32 = ctl_code(0x22, 0x804, 0, 0x0002);
pub const IOCTL_REGISTER_BRIDGE: u32 = ctl_code(0x22, 0x805, 0, 0x0002);
pub const IOCTL_GET_BRIDGE: u32 = ctl_code(0x22, 0x806, 0, 0x0001);
pub const IOCTL_REGISTER_SERVICE: u32 = ctl_code(0x22, 0x807, 0, 0x0002);

/// Fixed payload sizes shared with the Go client.
pub const STATUS_RESPONSE_SIZE: usize = 16;
pub const HEALTHY_ACK_REQUEST_SIZE: usize = 8;
pub const VERDICT_REQUEST_HEADER_SIZE: usize = 20;
pub const VERDICT_RESPONSE_SIZE: usize = 24;
pub const MAX_IOCTL_PAYLOAD: usize = 4096;
pub const MAX_IMAGE_PATH_UTF16_UNITS: usize = 260;

/// Boot circuit breaker.
pub const HEALTHY_BOOT_WINDOW_100NS: i64 = 600_000_000; // 60 s
pub const MAX_BOOT_ATTEMPTS: u32 = 3;

/// Synchronous verdict bridge. The driver may never block longer than this.
pub const MIN_VERDICT_TIMEOUT_MS: u64 = 20;
pub const MAX_VERDICT_TIMEOUT_MS: u64 = 50;
pub const DEFAULT_VERDICT_TIMEOUT_MS: u64 = 35;

/// Bounded shared ring and policy cache capacities (power-of-two table sizes).
pub const SHARED_RING_CAPACITY: u32 = 256;
pub const SHARED_RING_SLOT_BYTES: usize = 540; // 4 u32 + 8 u64 + 260 u16
pub const POLICY_CACHE_CAPACITY: usize = 512;
pub const RANSOMWARE_TRACKER_CAPACITY: usize = 512;
pub const RANSOMWARE_WRITE_BURST_LIMIT: u32 = 300;
pub const RANSOMWARE_BURST_WINDOW_100NS: i64 = 50_000_000; // 5 s
pub const MAX_PROTECTED_PIDS: usize = 16;

/// Pool tag `gShV`.
pub const POOL_TAG: u32 = 0x7668_5367;

/// Device and symbolic link names (UTF-16, no NUL terminator required).
pub const DEVICE_NAME_UTF16: &[u16] = &[
    b'\\' as u16,
    b'D' as u16,
    b'e' as u16,
    b'v' as u16,
    b'i' as u16,
    b'c' as u16,
    b'e' as u16,
    b'\\' as u16,
    b'V' as u16,
    b'g' as u16,
    b't' as u16,
    b'S' as u16,
    b'h' as u16,
    b'i' as u16,
    b'e' as u16,
    b'l' as u16,
    b'd' as u16,
];

pub const SYMLINK_NAME_UTF16: &[u16] = &[
    b'\\' as u16,
    b'?' as u16,
    b'?' as u16,
    b'\\' as u16,
    b'V' as u16,
    b'g' as u16,
    b't' as u16,
    b'S' as u16,
    b'h' as u16,
    b'i' as u16,
    b'e' as u16,
    b'l' as u16,
    b'd' as u16,
];

/// Registry path of the boot marker (persisted between boots).
pub const BOOT_MARKER_KEY_UTF16: &[u16] = &[
    // \Registry\Machine\System\CurrentControlSet\Services\VgtShield\Parameters
    0x005C, 0x0052, 0x0065, 0x0067, 0x0069, 0x0073, 0x0074, 0x0072, 0x0079, 0x005C, 0x004D, 0x0061,
    0x0063, 0x0068, 0x0069, 0x006E, 0x0065, 0x005C, 0x0053, 0x0079, 0x0073, 0x0074, 0x0065, 0x006D,
    0x005C, 0x0043, 0x0075, 0x0072, 0x0072, 0x0065, 0x006E, 0x0074, 0x0043, 0x006F, 0x006E, 0x0074,
    0x0072, 0x006F, 0x006C, 0x0053, 0x0065, 0x0074, 0x005C, 0x0053, 0x0065, 0x0072, 0x0076, 0x0069,
    0x0063, 0x0065, 0x0073, 0x005C, 0x0056, 0x0067, 0x0074, 0x0053, 0x0068, 0x0069, 0x0065, 0x006C,
    0x0064, 0x005C, 0x0050, 0x0061, 0x0072, 0x0061, 0x006D, 0x0065, 0x0074, 0x0065, 0x0072, 0x0073,
];

/// Value names of the persisted boot marker.
pub const VALUE_BOOT_MARKER_UTF16: &[u16] = &[
    0x0042, 0x006F, 0x006F, 0x0074, 0x004D, 0x0061, 0x0072, 0x006B, 0x0065, 0x0072,
];
pub const VALUE_BOOT_ATTEMPTS_UTF16: &[u16] = &[
    0x0042, 0x006F, 0x006F, 0x0074, 0x0041, 0x0074, 0x0074, 0x0065, 0x006D, 0x0070, 0x0074, 0x0073,
];

/// Image name of the protected user-mode service (compared case-insensitively).
pub const SERVICE_IMAGE_NAME_UTF16: &[u16] = &[
    0x0067, 0x0065, 0x0064, 0x0065, 0x0066, 0x0065, 0x006E, 0x0073, 0x0065, 0x002D, 0x0077, 0x0069,
    0x006E, 0x0064, 0x006F, 0x0077, 0x0073, 0x002E, 0x0065, 0x0078, 0x0065,
];

/// Tamper-shield protected directory prefix (case-insensitive, path may be on
/// any volume; the prefix after the volume device name is authoritative).
pub const PROTECTED_DATA_PREFIX_UTF16: &[u16] = &[
    0x005C, 0x0050, 0x0072, 0x006F, 0x0067, 0x0072, 0x0061, 0x006D, 0x0044, 0x0061, 0x0074, 0x0061,
    0x005C, 0x0056, 0x0047, 0x0054, 0x005C, 0x0047, 0x0065, 0x0044, 0x0065, 0x0066, 0x0065, 0x006E,
    0x0073, 0x0065, 0x005C,
];

/// Converts a millisecond timeout into a negative relative 100 ns interval.
///
/// Returns `None` on overflow so callers can fall back to the default instead
/// of blocking forever.
pub fn relative_timeout_100ns(milliseconds: u64) -> Option<i64> {
    let bounded = milliseconds.clamp(MIN_VERDICT_TIMEOUT_MS, MAX_VERDICT_TIMEOUT_MS);
    bounded.checked_mul(10_000).and_then(|value| {
        if value == 0 {
            None
        } else {
            Some(-(value as i64))
        }
    })
}
