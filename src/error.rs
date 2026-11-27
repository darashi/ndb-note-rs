use alloc::string::String;
use core::error::Error as StdError;
use core::fmt;

/// Errors returned while parsing JSON, validating bytes, or reading packed data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidVersion(u8),
    ShortBuffer,
    InvalidOffset(u32),
    InvalidPackedFlag(u8),
    InvalidContentLength,
    NulInTagElement,
    InvalidUtf8,
    InvalidHex,
    MissingField(&'static str),
    InvalidJsonShape(&'static str),
    ValueTooLarge(&'static str),
    Json(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVersion(version) => write!(f, "invalid ndb_note version {version}"),
            Self::ShortBuffer => write!(f, "buffer is too short for ndb_note"),
            Self::InvalidOffset(offset) => write!(f, "invalid string table offset {offset}"),
            Self::InvalidPackedFlag(flag) => write!(f, "invalid packed string flag {flag}"),
            Self::InvalidContentLength => {
                write!(f, "invalid length or terminator for note content")
            }
            Self::NulInTagElement => write!(f, "tag elements cannot contain NUL bytes"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 string"),
            Self::InvalidHex => write!(f, "invalid hex string"),
            Self::MissingField(field) => write!(f, "missing JSON field {field}"),
            Self::InvalidJsonShape(msg) => write!(f, "invalid JSON shape: {msg}"),
            Self::ValueTooLarge(field) => write!(f, "{field} is too large for ndb_note"),
            Self::Json(msg) => write!(f, "JSON error: {msg}"),
        }
    }
}

impl StdError for Error {}
