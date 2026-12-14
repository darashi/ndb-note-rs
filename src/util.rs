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

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
const HEX_VALUES: [u8; 256] = hex_values(true);
const LOWER_HEX_VALUES: [u8; 256] = hex_values(false);

const fn hex_values(allow_uppercase: bool) -> [u8; 256] {
    let mut values = [u8::MAX; 256];
    let mut i = 0;
    while i < HEX_DIGITS.len() {
        let digit = HEX_DIGITS[i];
        values[digit as usize] = i as u8;
        if allow_uppercase {
            values[digit.to_ascii_uppercase() as usize] = i as u8;
        }
        i += 1;
    }
    values
}

pub(crate) fn hex_digit(byte: u8) -> Option<u8> {
    let digit = HEX_VALUES[byte as usize];
    (digit != u8::MAX).then_some(digit)
}

pub(crate) fn decode_hex<const N: usize>(hex: &str) -> Result<[u8; N], Error> {
    decode_hex_with(hex.as_bytes(), &HEX_VALUES).ok_or(Error::InvalidHex)
}

/// Decode 64 lowercase hex characters, the only form the builder packs as an ID.
pub(crate) fn decode_lower_hex_id(hex: &[u8]) -> Option<[u8; 32]> {
    decode_hex_with(hex, &LOWER_HEX_VALUES)
}

#[inline]
fn decode_hex_with<const N: usize>(hex: &[u8], values: &[u8; 256]) -> Option<[u8; N]> {
    if hex.len() != N * 2 {
        return None;
    }
    let mut out = [0; N];
    // Invalid digits set the high bits. Check once, before returning the decoded bytes.
    let mut seen = 0;
    for (byte, &[high, low]) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
        let high = values[high as usize];
        let low = values[low as usize];
        seen |= high | low;
        *byte = (high << 4) | low;
    }
    (seen < 16).then_some(out)
}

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
    fn checks_both_digits_before_packing_hex() {
        assert_eq!(decode_hex("aB09Ff"), Ok([0xab, 0x09, 0xff]));
        for index in 0..64 {
            let mut hex = [b'0'; 64];
            hex[index] = b'G';
            let text = core::str::from_utf8(&hex).unwrap();
            assert_eq!(decode_hex::<32>(text), Err(Error::InvalidHex));
            assert_eq!(decode_lower_hex_id(&hex), None);
            hex[index] = b'A';
            assert_eq!(decode_lower_hex_id(&hex), None);
        }
    }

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
