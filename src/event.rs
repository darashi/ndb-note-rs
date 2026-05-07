use crate::error::Error;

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
    pub(crate) fn from_json(json: &str) -> Result<Self, Error> {
        json::parse(json)
    }
}
