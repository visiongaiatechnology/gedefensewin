// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
//! Bounded string/UTF-16 helpers. Every function has a hard output ceiling and
//! refuses allocation instead of panicking.

use crate::ffi::{CoTaskMemAlloc, E_OUTOFMEMORY, E_POINTER, HRESULT, LPWSTR, S_OK};

/// Display name returned through `IAntimalwareProvider::DisplayName`.
pub const DISPLAY_NAME: &str = "VGT GeDefense AMSI Provider";

/// Converts a NUL-terminated UTF-16LE byte buffer into bounded UTF-8 bytes.
/// Surrogates are decoded correctly; unpaired surrogates become U+FFFD. ASCII
/// control characters are replaced with spaces so names cannot inject control
/// bytes into the broker's JSON/ledger output.
pub fn utf16le_to_utf8(bytes: &[u8], maximum: usize) -> Vec<u8> {
    let mut output: Vec<u8> = Vec::new();
    if maximum == 0 {
        return output;
    }
    if output.try_reserve_exact(maximum).is_err() {
        return Vec::new();
    }
    let mut index = 0usize;
    let mut high_surrogate: Option<u16> = None;
    while index + 1 < bytes.len() {
        let unit = u16::from_le_bytes([bytes[index], bytes[index + 1]]);
        index += 2;
        if unit == 0 {
            break;
        }
        if let Some(high) = high_surrogate.take() {
            if (0xDC00..=0xDFFF).contains(&unit) {
                let codepoint =
                    0x1_0000 + (((high as u32 - 0xD800) << 10) | (unit as u32 - 0xDC00));
                push_char(
                    &mut output,
                    char::from_u32(codepoint).unwrap_or('\u{FFFD}'),
                    maximum,
                );
            } else {
                push_char(&mut output, '\u{FFFD}', maximum);
                push_unit(&mut output, unit, maximum);
            }
            continue;
        }
        if (0xD800..=0xDBFF).contains(&unit) {
            high_surrogate = Some(unit);
            continue;
        }
        if (0xDC00..=0xDFFF).contains(&unit) {
            push_char(&mut output, '\u{FFFD}', maximum);
            continue;
        }
        push_unit(&mut output, unit, maximum);
    }
    if high_surrogate.is_some() {
        push_char(&mut output, '\u{FFFD}', maximum);
    }
    for byte in output.iter_mut() {
        if *byte < 0x20 || *byte == 0x7f {
            *byte = b' ';
        }
    }
    output
}

fn push_unit(output: &mut Vec<u8>, unit: u16, maximum: usize) {
    let character = char::from_u32(unit as u32).unwrap_or('\u{FFFD}');
    push_char(output, character, maximum);
}

fn push_char(output: &mut Vec<u8>, character: char, maximum: usize) {
    let mut encoded = [0u8; 4];
    let encoded = character.encode_utf8(&mut encoded);
    if output.len() + encoded.len() > maximum {
        return;
    }
    output.extend_from_slice(encoded.as_bytes());
}

/// Converts a Rust string into a NUL-terminated UTF-16 buffer.
pub fn to_wide(text: &str) -> Option<Vec<u16>> {
    let mut wide: Vec<u16> = Vec::new();
    if wide.try_reserve_exact(text.len() + 1).is_err() {
        return None;
    }
    wide.extend(text.encode_utf16());
    wide.push(0);
    Some(wide)
}

/// Allocates the provider display name with `CoTaskMemAlloc`, as required by
/// the AMSI provider contract (the caller frees it with `CoTaskMemFree`).
///
/// # Safety
/// `display` must be null or point to valid writable `LPWSTR` storage.
pub unsafe fn alloc_display_name(display: *mut LPWSTR) -> HRESULT {
    if display.is_null() {
        return E_POINTER;
    }
    // SAFETY: null-checked above.
    unsafe {
        *display = core::ptr::null_mut();
    }
    let units: Vec<u16> = DISPLAY_NAME.encode_utf16().collect();
    let unit_count = units.len() + 1;
    let byte_count = match unit_count.checked_mul(2) {
        Some(bytes) => bytes,
        None => return E_OUTOFMEMORY,
    };
    // SAFETY: valid size; ownership transferred to the COM caller.
    let memory = unsafe { CoTaskMemAlloc(byte_count) } as *mut u16;
    if memory.is_null() {
        return E_OUTOFMEMORY;
    }
    // SAFETY: memory is a fresh allocation of unit_count * 2 bytes.
    unsafe {
        for (index, unit) in units.iter().enumerate() {
            *memory.add(index) = *unit;
        }
        *memory.add(unit_count - 1) = 0;
        *display = memory;
    }
    S_OK
}

/// Case-insensitive ASCII suffix test for the server image path check. Paths are
/// compared as UTF-16 units; any non-ASCII unit cannot match the expected ASCII
/// suffix and fails closed.
pub fn utf16_has_suffix_ignore_ascii_case(path: &[u16], suffix: &str) -> bool {
    let suffix_bytes = suffix.as_bytes();
    if path.len() < suffix_bytes.len() {
        return false;
    }
    let start = path.len() - suffix_bytes.len();
    for (index, expected) in suffix_bytes.iter().enumerate() {
        let unit = path[start + index];
        if unit > 0x7f {
            return false;
        }
        if !(unit as u8).eq_ignore_ascii_case(expected) {
            return false;
        }
    }
    true
}

/// Bounded ASCII prefix helper used by the unit tests.
#[cfg(test)]
pub fn wide_starts_with(wide: &[u16], prefix: &str) -> bool {
    let prefix_bytes = prefix.as_bytes();
    if wide.len() < prefix_bytes.len() {
        return false;
    }
    for (index, expected) in prefix_bytes.iter().enumerate() {
        if wide[index] > 0x7f || (wide[index] as u8) != *expected {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi::CoTaskMemFree;
    use core::ffi::c_void;

    fn encode_utf16le(text: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        for unit in text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes.push(0);
        bytes.push(0);
        bytes
    }

    #[test]
    fn utf16_conversion_is_bounded_and_lossy_safe() {
        assert_eq!(
            utf16le_to_utf8(&encode_utf16le("hello"), 32),
            b"hello".to_vec()
        );
        assert_eq!(
            utf16le_to_utf8(&encode_utf16le("Grüße"), 32),
            "Grüße".as_bytes().to_vec()
        );
        // Pairs of surrogate halves decode to one emoji.
        let emoji = "😀";
        assert_eq!(
            utf16le_to_utf8(&encode_utf16le(emoji), 32),
            emoji.as_bytes().to_vec()
        );
        // Ceiling respected exactly, never split inside a code point.
        let truncated = utf16le_to_utf8(&encode_utf16le("Grüße"), 3);
        assert!(truncated.len() <= 3);
        assert!(core::str::from_utf8(&truncated).is_ok());
        // Control characters are neutralised.
        let control = utf16le_to_utf8(&encode_utf16le("a\u{1}b"), 16);
        assert_eq!(control, b"a b".to_vec());
        // Unpaired high surrogate becomes U+FFFD.
        let lone = utf16le_to_utf8(&[0x00, 0xD8, 0x00, 0x00], 16);
        assert_eq!(lone, "\u{FFFD}".as_bytes().to_vec());
    }

    #[test]
    fn wide_strings_are_nul_terminated_and_bounded() {
        let wide = to_wide(r"\\.\pipe\vgt-gedefense-amsi").expect("wide");
        assert_eq!(wide.last(), Some(&0));
        assert!(wide_starts_with(&wide, r"\\.\pipe\"));
        assert!(to_wide("").is_some());
    }

    #[test]
    fn server_image_suffix_check_is_strict() {
        let suffix = r"\VGT\GeDefense\bin\gedefense-windows.exe";
        let path: Vec<u16> = r"C:\Program Files\VGT\GeDefense\bin\GEDEFENSE-WINDOWS.EXE"
            .encode_utf16()
            .collect();
        assert!(utf16_has_suffix_ignore_ascii_case(&path, suffix));
        let attacker: Vec<u16> = r"C:\Users\evil\gedefense-windows.exe"
            .encode_utf16()
            .collect();
        assert!(!utf16_has_suffix_ignore_ascii_case(&attacker, suffix));
        // The path check alone is NOT a trust decision: a user-controlled
        // directory that copies the expected suffix still matches. The pipe
        // client therefore additionally requires a LocalSystem server token
        // (`pipe::server_token_is_local_system`), which an unprivileged squatter
        // cannot present.
        let nested_squat: Vec<u16> = r"C:\Users\evil\VGT\GeDefense\bin\gedefense-windows.exe"
            .encode_utf16()
            .collect();
        assert!(utf16_has_suffix_ignore_ascii_case(&nested_squat, suffix));
        let unicode: Vec<u16> =
            "C:\\Program Files\\VGT\\GeDefense\\bin\\gedefense-windows.exe\u{00e4}"
                .encode_utf16()
                .collect();
        assert!(!utf16_has_suffix_ignore_ascii_case(&unicode, suffix));
        assert!(!utf16_has_suffix_ignore_ascii_case(&[], suffix));
    }

    #[test]
    fn display_name_allocation_is_owner_freeable() {
        let mut display: LPWSTR = core::ptr::null_mut();
        // SAFETY: valid stack pointer for the out parameter.
        let result = unsafe { alloc_display_name(&mut display) };
        assert_eq!(result, S_OK);
        assert!(!display.is_null());
        // SAFETY: pointer returned by CoTaskMemAlloc above.
        unsafe {
            assert_eq!(*display, 'V' as u16);
            CoTaskMemFree(display as *mut c_void);
        }
        // SAFETY: null is explicitly allowed and returns E_POINTER.
        let result = unsafe { alloc_display_name(core::ptr::null_mut()) };
        assert_eq!(result, E_POINTER);
    }
}
