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

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

pub(crate) fn push_hex<const N: usize>(out: &mut String, bytes: &[u8; N]) {
    const PAIRS: [[u8; 2]; 256] = {
        let mut pairs = [[0; 2]; 256];
        let mut i = 0;
        while i < pairs.len() {
            pairs[i] = [HEX_DIGITS[i >> 4], HEX_DIGITS[i & 0xf]];
            i += 1;
        }
        pairs
    };
    let encoded = bytes.map(|byte| PAIRS[byte as usize]);
    out.push_str(core::str::from_utf8(encoded.as_flattened()).expect("ASCII hex"));
}

pub(crate) fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    let mut start = 0;
    for (index, byte) in value.bytes().enumerate() {
        if !matches!(byte, 0..=0x1f | b'"' | b'\\') {
            continue;
        }
        // Only ASCII bytes need escaping, so both ends of the slice are UTF-8 boundaries.
        out.push_str(&value[start..index]);
        match byte {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\x08' => out.push_str("\\b"),
            b'\x0c' => out.push_str("\\f"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            _ => {
                out.push_str("\\u00");
                push_hex(out, &[byte]);
            }
        }
        start = index + 1;
    }
    out.push_str(&value[start..]);
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_lowercase_hex_for_every_byte() {
        for byte in 0..=u8::MAX {
            let mut out = String::new();
            push_hex(&mut out, &[byte]);
            assert_eq!(out, format!("{byte:02x}"));
        }
    }

    #[test]
    fn escapes_json_between_utf8_runs() {
        let mut out = String::new();
        push_json_string(&mut out, "\0é\"\\\x08\x0c\n\r\t雪\x1f😀/");
        assert_eq!(out, r#""\u0000é\"\\\b\f\n\r\t雪\u001f😀/""#);
    }
}
