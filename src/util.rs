use crate::error::Error;
use alloc::string::String;

pub(crate) fn bytes_ref<const N: usize>(bytes: &[u8], offset: usize) -> &[u8; N] {
    bytes[offset..offset + N]
        .try_into()
        .expect("validated fixed slice")
}

pub(crate) unsafe fn bytes_ref_unchecked<const N: usize>(bytes: &[u8], offset: usize) -> &[u8; N] {
    unsafe { &*(bytes.as_ptr().add(offset).cast::<[u8; N]>()) }
}

pub(crate) fn bytes_to_str(bytes: &[u8]) -> Result<&str, Error> {
    core::str::from_utf8(bytes).map_err(|_| Error::InvalidUtf8)
}

pub(crate) unsafe fn bytes_to_str_unchecked(bytes: &[u8]) -> &str {
    unsafe { core::str::from_utf8_unchecked(bytes) }
}

pub(crate) fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().expect("u16 slice"))
}

pub(crate) unsafe fn read_u16_unchecked(bytes: &[u8], offset: usize) -> u16 {
    unsafe { u16::from_le(core::ptr::read_unaligned(bytes.as_ptr().add(offset).cast())) }
}

pub(crate) fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("u32 slice"))
}

pub(crate) unsafe fn read_u32_unchecked(bytes: &[u8], offset: usize) -> u32 {
    unsafe { u32::from_le(core::ptr::read_unaligned(bytes.as_ptr().add(offset).cast())) }
}

pub(crate) fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("u64 slice"))
}

pub(crate) unsafe fn read_u64_unchecked(bytes: &[u8], offset: usize) -> u64 {
    unsafe { u64::from_le(core::ptr::read_unaligned(bytes.as_ptr().add(offset).cast())) }
}

pub(crate) fn write_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

pub(crate) fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

pub(crate) fn write_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

pub(crate) fn hex_decode_into<const N: usize>(hex: &str, out: &mut [u8; N]) -> Result<(), Error> {
    if hex.len() != N * 2 {
        return Err(Error::InvalidHex);
    }
    let bytes = hex.as_bytes();
    for index in 0..N {
        let high = hex_value(bytes[index * 2])?;
        let low = hex_value(bytes[index * 2 + 1])?;
        out[index] = (high << 4) | low;
    }
    Ok(())
}

/// Decode 64 lowercase hex characters, the only form the builder packs as an ID.
pub(crate) fn decode_lower_hex_id(hex: &[u8]) -> Option<[u8; 32]> {
    let hex: &[u8; 64] = hex.try_into().ok()?;
    let mut out = [0_u8; 32];
    for (byte, &[high, low]) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
        *byte = (lower_hex_value(high)? << 4) | lower_hex_value(low)?;
    }
    Some(out)
}

fn lower_hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn hex_value(byte: u8) -> Result<u8, Error> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(Error::InvalidHex),
    }
}

pub(crate) fn push_hex(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
}

pub(crate) fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch <= '\u{1f}' => {
                out.push_str("\\u");
                let code = ch as u32;
                out.push(char::from_digit((code >> 12) & 0xf, 16).expect("hex digit"));
                out.push(char::from_digit((code >> 8) & 0xf, 16).expect("hex digit"));
                out.push(char::from_digit((code >> 4) & 0xf, 16).expect("hex digit"));
                out.push(char::from_digit(code & 0xf, 16).expect("hex digit"));
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
}
