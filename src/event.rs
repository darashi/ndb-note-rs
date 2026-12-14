use crate::error::Error;
use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

mod json;

/// A 32-byte Nostr event ID.
pub type Id = [u8; 32];

/// A 32-byte x-only Nostr public key.
pub type Pubkey = [u8; 32];

/// A 64-byte Schnorr signature.
pub type Sig = [u8; 64];

/// Owned raw Nostr event data.
///
/// `Event` is the JSON-level representation. Use [`crate::NdbNoteBuf::from_event`] to encode it
/// as packed `ndb_note` bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub id: Id,
    pub pubkey: Pubkey,
    pub sig: Sig,
    pub created_at: u64,
    pub kind: u32,
    pub tags: Vec<Vec<String>>,
    pub content: String,
}

impl Event {
    /// Borrow this event as an [`EventRef`].
    pub fn as_event_ref(&self) -> EventRef<'_, Vec<String>> {
        EventRef {
            id: &self.id,
            pubkey: &self.pubkey,
            sig: &self.sig,
            created_at: self.created_at,
            kind: self.kind,
            tags: &self.tags,
            content: &self.content,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_json(json: &str) -> Result<Self, Error> {
        let event = json::parse(json)?;
        Ok(Self {
            id: event.id,
            pubkey: event.pubkey,
            sig: event.sig,
            created_at: event.created_at,
            kind: event.kind,
            tags: event
                .tags
                .iter()
                .map(|tag| tag.iter().map(|elem| elem.as_ref().to_owned()).collect())
                .collect(),
            content: event.content.into_owned(),
        })
    }
}

/// Borrowed raw Nostr event data.
///
/// Use [`crate::NdbNoteBuf::from_event_ref`] to encode fields that live elsewhere without copying
/// them into an [`Event`]. `T` is one tag, such as `Vec<String>`, `&[&str]`, or `[&str; 2]`.
#[derive(Debug, PartialEq, Eq)]
pub struct EventRef<'a, T> {
    pub id: &'a Id,
    pub pubkey: &'a Pubkey,
    pub sig: &'a Sig,
    pub created_at: u64,
    pub kind: u32,
    pub tags: &'a [T],
    pub content: &'a str,
}

// The view holds `&[T]`, so copying it never needs `T: Clone` or `T: Copy`.
impl<T> Clone for EventRef<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for EventRef<'_, T> {}

/// An event parsed from JSON that borrows every string without escapes from the input.
pub(crate) struct ParsedEvent<'a> {
    pub(crate) id: Id,
    pub(crate) pubkey: Pubkey,
    pub(crate) sig: Sig,
    pub(crate) created_at: u64,
    pub(crate) kind: u32,
    pub(crate) tags: ParsedTags<'a>,
    pub(crate) content: Cow<'a, str>,
}

impl<'a> ParsedEvent<'a> {
    pub(crate) fn from_json(json: &'a str) -> Result<Self, Error> {
        json::parse(json)
    }
}

/// All tags share one element buffer. Repeated end offsets represent empty tags.
#[derive(Default)]
pub(crate) struct ParsedTags<'a> {
    elements: Vec<Cow<'a, str>>,
    ends: Vec<usize>,
}

impl<'a> ParsedTags<'a> {
    pub(crate) fn iter(&self) -> impl ExactSizeIterator<Item = &[Cow<'a, str>]> + Clone {
        let mut start = 0;
        self.ends.iter().map(move |&end| {
            let tag = &self.elements[start..end];
            start = end;
            tag
        })
    }
}
