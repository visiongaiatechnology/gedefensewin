// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
//! Strict request/response codec for the AMSI broker pipe.
//!
//! The byte-for-byte twin of Go package `internal/amsi/protocol`. Both sides
//! assert the same golden frame in their test suites. Every length is checked
//! against a hard ceiling before a buffer is allocated, and decoding rejects
//! unknown versions, reserved flags, wrong magic and trailing bytes.

use crate::ScanError;

pub const MAGIC: u32 = 0x534D_4156; // little-endian bytes "VAMS"
pub const VERSION: u16 = 1;
pub const HEADER_SIZE: usize = 32;
pub const LENGTH_PREFIX_SIZE: usize = 4;
pub const MAX_FRAME_BYTES: usize = 256 * 1024;
pub const MAX_CONTENT_BYTES: usize = 64 * 1024;
pub const MAX_APP_NAME_BYTES: usize = 256;
pub const MAX_CONTENT_NAME_BYTES: usize = 512;
pub const RESPONSE_SIZE: usize = 12;

pub const VERDICT_ALLOW: u16 = 0;
pub const VERDICT_BLOCK: u16 = 1;

/// Decoded request body, used only by the DLL's cross-language conformance
/// tests. The provider only encodes; the broker only decodes.
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub session_id: u64,
    pub content_size: u64,
    pub app_name: Vec<u8>,
    pub content_name: Vec<u8>,
    pub content: Vec<u8>,
    pub truncated: bool,
}

fn write_u16(target: &mut [u8], offset: usize, value: u16) {
    target[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(target: &mut [u8], offset: usize, value: u32) {
    target[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64(target: &mut [u8], offset: usize, value: u64) {
    target[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn read_u16(source: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([source[offset], source[offset + 1]])
}

fn read_u32(source: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        source[offset],
        source[offset + 1],
        source[offset + 2],
        source[offset + 3],
    ])
}

#[cfg(test)]
fn read_u64(source: &[u8], offset: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&source[offset..offset + 8]);
    u64::from_le_bytes(bytes)
}

/// Builds one complete length-prefixed request frame.
pub fn encode_request(
    session_id: u64,
    content_size: u64,
    app_name: &[u8],
    content_name: &[u8],
    content: &[u8],
) -> Result<Vec<u8>, ScanError> {
    if content.len() > MAX_CONTENT_BYTES {
        return Err(ScanError::Protocol);
    }
    if app_name.len() > MAX_APP_NAME_BYTES || content_name.len() > MAX_CONTENT_NAME_BYTES {
        return Err(ScanError::Protocol);
    }
    if content_size < content.len() as u64 {
        return Err(ScanError::Protocol);
    }
    let payload_size = HEADER_SIZE + content.len() + app_name.len() + content_name.len();
    if payload_size > MAX_FRAME_BYTES {
        return Err(ScanError::Protocol);
    }
    let total = LENGTH_PREFIX_SIZE + payload_size;
    let mut frame: Vec<u8> = Vec::new();
    frame
        .try_reserve_exact(total)
        .map_err(|_| ScanError::OutOfMemory)?;
    frame.resize(total, 0);
    write_u32(&mut frame, 0, payload_size as u32);
    write_u32(&mut frame, LENGTH_PREFIX_SIZE, MAGIC);
    write_u16(&mut frame, LENGTH_PREFIX_SIZE + 4, VERSION);
    write_u16(&mut frame, LENGTH_PREFIX_SIZE + 6, 0);
    write_u64(&mut frame, LENGTH_PREFIX_SIZE + 8, session_id);
    write_u16(&mut frame, LENGTH_PREFIX_SIZE + 16, app_name.len() as u16);
    write_u16(
        &mut frame,
        LENGTH_PREFIX_SIZE + 18,
        content_name.len() as u16,
    );
    write_u32(&mut frame, LENGTH_PREFIX_SIZE + 20, content.len() as u32);
    write_u64(&mut frame, LENGTH_PREFIX_SIZE + 24, content_size);
    let mut offset = LENGTH_PREFIX_SIZE + HEADER_SIZE;
    frame[offset..offset + content.len()].copy_from_slice(content);
    offset += content.len();
    frame[offset..offset + app_name.len()].copy_from_slice(app_name);
    offset += app_name.len();
    frame[offset..offset + content_name.len()].copy_from_slice(content_name);
    Ok(frame)
}

/// Decodes a complete length-prefixed request frame. Used by tests to prove
/// that the provider emits exactly the format the Go broker accepts.
#[cfg(test)]
pub fn decode_request_frame(frame: &[u8]) -> Result<Request, ScanError> {
    if frame.len() < LENGTH_PREFIX_SIZE + HEADER_SIZE {
        return Err(ScanError::Protocol);
    }
    let declared = read_u32(frame, 0) as usize;
    if !(HEADER_SIZE..=MAX_FRAME_BYTES).contains(&declared) {
        return Err(ScanError::Protocol);
    }
    if frame.len() != LENGTH_PREFIX_SIZE + declared {
        return Err(ScanError::Protocol);
    }
    let payload = &frame[LENGTH_PREFIX_SIZE..];
    if read_u32(payload, 0) != MAGIC || read_u16(payload, 4) != VERSION || read_u16(payload, 6) != 0
    {
        return Err(ScanError::Protocol);
    }
    let session_id = read_u64(payload, 8);
    let app_length = read_u16(payload, 16) as usize;
    let name_length = read_u16(payload, 18) as usize;
    let content_length = read_u32(payload, 20) as usize;
    let content_size = read_u64(payload, 24);
    if content_length > MAX_CONTENT_BYTES
        || app_length > MAX_APP_NAME_BYTES
        || name_length > MAX_CONTENT_NAME_BYTES
        || content_size < content_length as u64
    {
        return Err(ScanError::Protocol);
    }
    let expected = HEADER_SIZE + content_length + app_length + name_length;
    if expected != payload.len() {
        return Err(ScanError::Protocol);
    }
    let mut offset = HEADER_SIZE;
    let content = payload[offset..offset + content_length].to_vec();
    offset += content_length;
    let app_name = payload[offset..offset + app_length].to_vec();
    offset += app_length;
    let content_name = payload[offset..offset + name_length].to_vec();
    Ok(Request {
        session_id,
        content_size,
        app_name,
        content_name,
        content,
        truncated: content_size > content_length as u64,
    })
}

/// Decodes the fixed-size broker verdict frame. Returns true only for an
/// explicit `AMSI_RESULT_DETECTED`; every malformed frame keeps the host clean.
pub fn decode_response(frame: &[u8]) -> Result<bool, ScanError> {
    if frame.len() != RESPONSE_SIZE {
        return Err(ScanError::Protocol);
    }
    if read_u32(frame, 0) != MAGIC || read_u16(frame, 4) != VERSION {
        return Err(ScanError::Protocol);
    }
    let verdict = read_u16(frame, 6);
    let reason = read_u16(frame, 8);
    let reserved = read_u16(frame, 10);
    if reserved != 0 {
        return Err(ScanError::Protocol);
    }
    match verdict {
        VERDICT_ALLOW => Ok(false),
        VERDICT_BLOCK => {
            if reason != 1 {
                return Err(ScanError::Protocol);
            }
            Ok(true)
        }
        _ => Err(ScanError::Protocol),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cross-language conformance vector. TestGoldenRequestFrame in Go package
    /// internal/amsi/protocol asserts the same bytes in the other direction.
    const GOLDEN_FRAME_HEX: &str = concat!(
        "2c000000",
        "56414d53",
        "0100",
        "0000",
        "8877665544332211",
        "0300",
        "0500",
        "04000000",
        "0400000000000000",
        "74657374",
        "417070",
        "6e2e707331"
    );

    fn hex_encode(bytes: &[u8]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut encoded = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            encoded.push(DIGITS[(byte >> 4) as usize] as char);
            encoded.push(DIGITS[(byte & 0x0f) as usize] as char);
        }
        encoded
    }

    #[test]
    fn golden_request_frame_matches_go_protocol() {
        let frame =
            encode_request(0x1122_3344_5566_7788, 4, b"App", b"n.ps1", b"test").expect("encode");
        assert_eq!(hex_encode(&frame), GOLDEN_FRAME_HEX);
    }

    #[test]
    fn request_roundtrip_preserves_fields() {
        for (session, content_size, content) in [
            (0u64, 0u64, b"".to_vec()),
            (1, 4, b"test".to_vec()),
            (
                u64::MAX,
                MAX_CONTENT_BYTES as u64 + 1,
                vec![b'A'; MAX_CONTENT_BYTES],
            ),
        ] {
            let app = vec![b'a'; MAX_APP_NAME_BYTES];
            let name = vec![b'b'; MAX_CONTENT_NAME_BYTES];
            let frame =
                encode_request(session, content_size, &app, &name, &content).expect("encode");
            let decoded = decode_request_frame(&frame).expect("decode");
            assert_eq!(decoded.session_id, session);
            assert_eq!(decoded.content_size, content_size);
            assert_eq!(decoded.app_name, app);
            assert_eq!(decoded.content_name, name);
            assert_eq!(decoded.content, content);
            assert_eq!(decoded.truncated, content_size > content.len() as u64);
        }
    }

    #[test]
    fn encode_rejects_oversize_and_inconsistent_input() {
        let oversize = vec![b'x'; MAX_CONTENT_BYTES + 1];
        assert!(encode_request(0, oversize.len() as u64, b"", b"", &oversize).is_err());
        let long_app = vec![b'a'; MAX_APP_NAME_BYTES + 1];
        assert!(encode_request(0, 0, &long_app, b"", b"").is_err());
        let long_name = vec![b'a'; MAX_CONTENT_NAME_BYTES + 1];
        assert!(encode_request(0, 0, b"", &long_name, b"").is_err());
        assert!(encode_request(0, 2, b"", b"", b"abc").is_err());
    }

    #[test]
    fn decode_rejects_tampered_frames_without_panicking() {
        let frame = encode_request(7, 4, b"App", b"n.ps1", b"test").expect("encode");
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..2000 {
            let mut clone = frame.clone();
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let position = (state % clone.len() as u64) as usize;
            clone[position] ^= (state >> 32) as u8;
            let _ = decode_request_frame(&clone);
        }
        let mut truncated = frame.clone();
        truncated.pop();
        assert!(decode_request_frame(&truncated).is_err());
        let mut trailing = frame.clone();
        trailing.push(0);
        assert!(decode_request_frame(&trailing).is_err());
    }

    #[test]
    fn response_decoding_is_strict() {
        let block = [
            b'V', b'A', b'M', b'S', 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
        ];
        assert!(decode_response(&block).expect("block response"));
        let allow = [
            b'V', b'A', b'M', b'S', 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert!(!decode_response(&allow).expect("allow response"));
        let mut tampered = block;
        tampered[6] = 9;
        assert!(decode_response(&tampered).is_err());
        tampered = block;
        tampered[10] = 1;
        assert!(decode_response(&tampered).is_err());
        assert!(decode_response(&block[..11]).is_err());
    }
}
