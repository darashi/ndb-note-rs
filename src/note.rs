use crate::error::Error;
use crate::event::{Event, EventRef, Id, ParsedEvent, Pubkey, Sig};
use crate::util::{
    bytes_ref, bytes_ref_unchecked, bytes_to_str, bytes_to_str_unchecked, decode_lower_hex_id,
    push_hex, push_json_string, read_u16, read_u16_unchecked, read_u32, read_u32_unchecked,
    read_u64, read_u64_unchecked, write_u16, write_u32, write_u64,
};
use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

/// The supported `ndb_note` binary format version.
pub const VERSION: u8 = 1;

/// The fixed-size header length of an `ndb_note` v1 record.
pub const NOTE_HEADER_LEN: usize = 160;

const VERSION_OFFSET: usize = 0;
const FLAGS_OFFSET: usize = 2;
const ID_OFFSET: usize = 4;
const PUBKEY_OFFSET: usize = 36;
const SIG_OFFSET: usize = 68;
const CREATED_AT_OFFSET: usize = 132;
const KIND_OFFSET: usize = 140;
const CONTENT_LEN_OFFSET: usize = 144;
const CONTENT_OFFSET: usize = 148;
const STRINGS_OFFSET: usize = 152;
const TAGS_COUNT_OFFSET: usize = 158;
const TAGS_DATA_OFFSET: usize = 160;

const PACKED_STR: u8 = 1;
const PACKED_ID: u8 = 2;
const OFFSET_MASK: u32 = 0x00ff_ffff;

/// Borrowed view over validated `ndb_note` bytes.
///
/// An `NdbNote` does not copy the underlying bytes. Methods that read strings validate packed
/// string offsets and UTF-8 before returning borrowed data.
#[derive(Clone, Copy, Debug)]
pub struct NdbNote<'a> {
    bytes: &'a [u8],
}

impl<'a> NdbNote<'a> {
    /// Validate and borrow raw `ndb_note` bytes.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < NOTE_HEADER_LEN {
            return Err(Error::ShortBuffer);
        }
        let note = Self { bytes };
        if note.version() != VERSION {
            return Err(Error::InvalidVersion(note.version()));
        }
        note.validate()?;
        Ok(note)
    }

    /// Return the original borrowed bytes.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Return an unchecked fast-path view over this validated note.
    pub fn as_trusted(&self) -> TrustedNdbNote<'a> {
        TrustedNdbNote { bytes: self.bytes }
    }

    /// Return the `ndb_note` format version.
    pub fn version(&self) -> u8 {
        self.bytes[VERSION_OFFSET]
    }

    /// Return note flags from the auxiliary header field.
    pub fn flags(&self) -> u16 {
        read_u16(self.bytes, FLAGS_OFFSET)
    }

    /// Return the event ID.
    pub fn id(&self) -> &'a Id {
        bytes_ref(self.bytes, ID_OFFSET)
    }

    /// Return the event public key.
    pub fn pubkey(&self) -> &'a Pubkey {
        bytes_ref(self.bytes, PUBKEY_OFFSET)
    }

    /// Return the event signature.
    pub fn sig(&self) -> &'a Sig {
        bytes_ref(self.bytes, SIG_OFFSET)
    }

    /// Return the event creation timestamp.
    pub fn created_at(&self) -> u64 {
        read_u64(self.bytes, CREATED_AT_OFFSET)
    }

    /// Return the event kind.
    pub fn kind(&self) -> u32 {
        read_u32(self.bytes, KIND_OFFSET)
    }

    /// Return the stored content length in bytes.
    pub fn content_len(&self) -> u32 {
        read_u32(self.bytes, CONTENT_LEN_OFFSET)
    }

    /// Return the event content as UTF-8.
    pub fn content(&self) -> Result<&'a str, Error> {
        let raw = read_u32(self.bytes, CONTENT_OFFSET);
        let storage = match (raw >> 24) as u8 {
            0 => self.string_table_tail(raw)?,
            PACKED_STR => &self.bytes[CONTENT_OFFSET..CONTENT_OFFSET + 3],
            flag => return Err(Error::InvalidPackedFlag(flag)),
        };
        let len = self.content_len() as usize;
        if storage.get(len) != Some(&0) {
            return Err(Error::InvalidContentLength);
        }
        bytes_to_str(&storage[..len])
    }

    /// Iterate over tags in storage order.
    pub fn tags(&self) -> Tags<'a> {
        Tags {
            note: *self,
            next_offset: TAGS_DATA_OFFSET,
            remaining: read_u16(self.bytes, TAGS_COUNT_OFFSET),
        }
    }

    /// Convert this note into an owned JSON-level [`Event`].
    pub fn to_event(&self) -> Result<Event, Error> {
        let mut tags = Vec::new();
        for tag in self.tags() {
            let tag = tag?;
            let mut elems = Vec::new();
            for elem in tag.elements() {
                elems.push(elem?.to_json_string()?);
            }
            tags.push(elems);
        }

        Ok(Event {
            id: *self.id(),
            pubkey: *self.pubkey(),
            sig: *self.sig(),
            created_at: self.created_at(),
            kind: self.kind(),
            tags,
            content: self.content()?.to_owned(),
        })
    }

    /// Serialize this note to a compact Nostr event JSON object.
    ///
    /// The field order matches `nostrdb`'s `ndb_note_json`: `id`, `pubkey`, `created_at`, `kind`,
    /// `tags`, `content`, `sig`.
    pub fn to_json_string(&self) -> Result<String, Error> {
        // Hex doubles the fixed fields and IDs, and text grows by its quotes and commas, so twice
        // the packed length covers most notes. The 64 bytes cover the JSON keys of small notes.
        // The slice may end with bytes the note does not use, so the length is capped by what the
        // content and one 64-byte value per tag slot can occupy.
        let strings_offset = self.strings_offset();
        let slots = (strings_offset - TAGS_DATA_OFFSET) / 4;
        let used = strings_offset
            .saturating_add(self.content_len() as usize + 1)
            .saturating_add(slots.saturating_mul(65))
            .min(self.bytes.len());
        let mut out = String::with_capacity(used.saturating_mul(2).saturating_add(64));
        self.write_json(&mut out)?;
        Ok(out)
    }

    /// Append the JSON object that [`Self::to_json_string`] returns to `out`.
    ///
    /// On error, `out` keeps only what it held before the call.
    pub fn write_json(&self, out: &mut String) -> Result<(), Error> {
        let start = out.len();
        let result = self.push_json(out);
        if result.is_err() {
            out.truncate(start);
        }
        result
    }

    fn push_json(&self, out: &mut String) -> Result<(), Error> {
        out.push_str("{\"id\":\"");
        push_hex(out, self.id());
        out.push_str("\",\"pubkey\":\"");
        push_hex(out, self.pubkey());
        out.push_str("\",\"created_at\":");
        write!(out, "{}", self.created_at()).expect("writing to a String");
        out.push_str(",\"kind\":");
        write!(out, "{}", self.kind()).expect("writing to a String");
        out.push_str(",\"tags\":[");

        for (tag_index, tag) in self.tags().enumerate() {
            let tag = tag?;
            if tag_index != 0 {
                out.push(',');
            }
            out.push('[');
            for (elem_index, elem) in tag.elements().enumerate() {
                if elem_index != 0 {
                    out.push(',');
                }
                match elem? {
                    TagElement::Text(text) => push_json_string(out, text),
                    TagElement::Id(id) => {
                        out.push('"');
                        push_hex(out, id);
                        out.push('"');
                    }
                }
            }
            out.push(']');
        }

        out.push_str("],\"content\":");
        push_json_string(out, self.content()?);
        out.push_str(",\"sig\":\"");
        push_hex(out, self.sig());
        out.push_str("\"}");
        Ok(())
    }

    fn validate(&self) -> Result<(), Error> {
        let strings_offset = self.strings_offset();
        if !(NOTE_HEADER_LEN..=self.bytes.len()).contains(&strings_offset) {
            return Err(Error::InvalidOffset(strings_offset as u32));
        }
        self.content()?;
        for tag in self.tags() {
            for elem in tag?.elements() {
                elem?;
            }
        }
        Ok(())
    }

    fn strings_offset(&self) -> usize {
        read_u32(self.bytes, STRINGS_OFFSET) as usize
    }

    // Without this, the extra callers in Tag::get and Tag::letter kept packed_str out of
    // TagElements::next, and iterating elements took 1.3x as long.
    #[inline(always)]
    fn packed_str(&self, offset: usize) -> Result<TagElement<'a>, Error> {
        let raw = read_u32(self.bytes, offset);
        let flag = (raw >> 24) as u8;
        match flag {
            0 => {
                let bytes = self.string_table_tail(raw)?;
                let len = bytes
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or(Error::InvalidOffset(raw))?;
                Ok(TagElement::Text(bytes_to_str(&bytes[..len])?))
            }
            PACKED_STR => {
                let bytes = &self.bytes[offset..offset + 3];
                let len = bytes.iter().position(|b| *b == 0).unwrap_or(3);
                Ok(TagElement::Text(bytes_to_str(&bytes[..len])?))
            }
            PACKED_ID => {
                let offset = raw & OFFSET_MASK;
                let id = self
                    .string_table_tail(offset)?
                    .first_chunk()
                    .ok_or(Error::InvalidOffset(offset))?;
                Ok(TagElement::Id(id))
            }
            _ => Err(Error::InvalidPackedFlag(flag)),
        }
    }

    fn string_table_tail(&self, offset: u32) -> Result<&'a [u8], Error> {
        self.bytes
            .get(self.strings_offset()..)
            .and_then(|table| table.get(offset as usize..))
            .ok_or(Error::InvalidOffset(offset))
    }
}

/// Borrowed fast-path view over trusted `ndb_note` bytes.
///
/// `TrustedNdbNote` skips bounds, offset, packed flag, and UTF-8 validation while reading. Use it
/// only for bytes that were already validated by [`NdbNote::from_bytes`] or produced by
/// [`NdbNoteBuf`].
#[derive(Clone, Copy, Debug)]
pub struct TrustedNdbNote<'a> {
    bytes: &'a [u8],
}

impl<'a> TrustedNdbNote<'a> {
    /// Borrow raw bytes as a trusted note without validating them.
    ///
    /// # Safety
    ///
    /// `bytes` must contain a complete, valid version 1 `ndb_note`. All packed string offsets,
    /// tag counts, fixed-width fields, packed flags, and text bytes must be valid for the lifetime
    /// of the returned view. The content storage must contain `content_len` bytes of valid UTF-8
    /// followed by a NUL terminator.
    pub unsafe fn from_bytes_unchecked(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Return the original borrowed bytes.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Return the `ndb_note` format version.
    pub fn version(&self) -> u8 {
        self.bytes[VERSION_OFFSET]
    }

    /// Return note flags from the auxiliary header field.
    pub fn flags(&self) -> u16 {
        unsafe { read_u16_unchecked(self.bytes, FLAGS_OFFSET) }
    }

    /// Return the event ID.
    pub fn id(&self) -> &'a Id {
        unsafe { bytes_ref_unchecked(self.bytes, ID_OFFSET) }
    }

    /// Return the event public key.
    pub fn pubkey(&self) -> &'a Pubkey {
        unsafe { bytes_ref_unchecked(self.bytes, PUBKEY_OFFSET) }
    }

    /// Return the event signature.
    pub fn sig(&self) -> &'a Sig {
        unsafe { bytes_ref_unchecked(self.bytes, SIG_OFFSET) }
    }

    /// Return the event creation timestamp.
    pub fn created_at(&self) -> u64 {
        unsafe { read_u64_unchecked(self.bytes, CREATED_AT_OFFSET) }
    }

    /// Return the event kind.
    pub fn kind(&self) -> u32 {
        unsafe { read_u32_unchecked(self.bytes, KIND_OFFSET) }
    }

    /// Return the stored content length in bytes.
    pub fn content_len(&self) -> u32 {
        unsafe { read_u32_unchecked(self.bytes, CONTENT_LEN_OFFSET) }
    }

    /// Return the event content without UTF-8 validation.
    pub fn content(&self) -> &'a str {
        let raw = unsafe { read_u32_unchecked(self.bytes, CONTENT_OFFSET) };
        let start = if raw >> 24 == 0 {
            self.strings_offset() + raw as usize
        } else {
            CONTENT_OFFSET
        };
        let bytes = &self.bytes[start..start + self.content_len() as usize];
        // Both validation and the builder guarantee UTF-8 across the full stored length.
        unsafe { bytes_to_str_unchecked(bytes) }
    }

    /// Iterate over tags in storage order without validation.
    pub fn tags(&self) -> TrustedTags<'a> {
        TrustedTags {
            note: *self,
            next_offset: TAGS_DATA_OFFSET,
            remaining: unsafe { read_u16_unchecked(self.bytes, TAGS_COUNT_OFFSET) },
        }
    }

    fn strings_offset(&self) -> usize {
        unsafe { read_u32_unchecked(self.bytes, STRINGS_OFFSET) as usize }
    }

    // Without this, the extra callers in Tag::get and Tag::letter kept packed_str out of
    // TagElements::next, and iterating elements took 1.3x as long.
    #[inline(always)]
    fn packed_str(&self, offset: usize) -> TagElement<'a> {
        let raw = unsafe { read_u32_unchecked(self.bytes, offset) };
        let flag = (raw >> 24) as u8;
        match flag {
            0 => {
                let offset = raw & OFFSET_MASK;
                let bytes = self.string_table_bytes(offset);
                TagElement::Text(unsafe { bytes_to_str_unchecked(bytes) })
            }
            PACKED_STR => {
                let bytes = &self.bytes[offset..offset + 3];
                let len = bytes.iter().position(|b| *b == 0).unwrap_or(3);
                TagElement::Text(unsafe { bytes_to_str_unchecked(&bytes[..len]) })
            }
            PACKED_ID => {
                let start = self.strings_offset() + ((raw & OFFSET_MASK) as usize);
                TagElement::Id(unsafe { bytes_ref_unchecked(self.bytes, start) })
            }
            _ => unreachable!("trusted ndb_note has valid packed string flags"),
        }
    }

    fn string_table_bytes(&self, offset: u32) -> &'a [u8] {
        let start = self.strings_offset() + offset as usize;
        let len = self.bytes[start..]
            .iter()
            .position(|b| *b == 0)
            .expect("trusted ndb_note has nul-terminated strings");
        &self.bytes[start..start + len]
    }
}

/// Iterator over tags in a [`TrustedNdbNote`].
pub struct TrustedTags<'a> {
    note: TrustedNdbNote<'a>,
    next_offset: usize,
    remaining: u16,
}

impl<'a> Iterator for TrustedTags<'a> {
    type Item = TrustedTag<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }

        let count = unsafe { read_u16_unchecked(self.note.bytes, self.next_offset) };
        let data_offset = self.next_offset + 2;
        self.next_offset = data_offset + count as usize * 4;
        self.remaining -= 1;

        Some(TrustedTag {
            note: self.note,
            data_offset,
            count,
        })
    }
}

/// Borrowed fast-path view over one trusted tag.
#[derive(Clone, Copy)]
pub struct TrustedTag<'a> {
    note: TrustedNdbNote<'a>,
    data_offset: usize,
    count: u16,
}

impl<'a> TrustedTag<'a> {
    /// Return the number of elements in this tag.
    pub fn len(&self) -> u16 {
        self.count
    }

    /// Return true when this tag has no elements.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Return the element at `index` without validation.
    pub fn get(&self, index: u16) -> Option<TagElement<'a>> {
        (index < self.count).then(|| {
            self.note
                .packed_str(element_offset(self.data_offset, index))
        })
    }

    /// Return the tag name when it is a single byte, such as `b'p'` or `b'e'`.
    ///
    /// This reads the packed name without building a [`TagElement`].
    pub fn letter(&self) -> Option<u8> {
        if self.count == 0 {
            return None;
        }
        let raw = unsafe { read_u32_unchecked(self.note.bytes, self.data_offset) };
        match raw.to_le_bytes() {
            [byte, 0, _, PACKED_STR] if byte != 0 => Some(byte),
            [_, _, _, 0] => single_byte(self.note.packed_str(self.data_offset)),
            _ => None,
        }
    }

    /// Iterate over tag elements in storage order without validation.
    pub fn elements(&self) -> TrustedTagElements<'a> {
        TrustedTagElements {
            note: self.note,
            next_offset: self.data_offset,
            remaining: self.count,
        }
    }
}

/// Iterator over elements in a [`TrustedTag`].
pub struct TrustedTagElements<'a> {
    note: TrustedNdbNote<'a>,
    next_offset: usize,
    remaining: u16,
}

impl<'a> Iterator for TrustedTagElements<'a> {
    type Item = TagElement<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let offset = self.next_offset;
        self.next_offset += 4;
        self.remaining -= 1;
        Some(self.note.packed_str(offset))
    }
}

/// Iterator over tags in an [`NdbNote`].
pub struct Tags<'a> {
    note: NdbNote<'a>,
    next_offset: usize,
    remaining: u16,
}

impl<'a> Iterator for Tags<'a> {
    type Item = Result<Tag<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let tags_end = self.note.strings_offset();
        if self.next_offset + 2 > tags_end {
            self.remaining = 0;
            return Some(Err(Error::ShortBuffer));
        }

        let count = read_u16(self.note.bytes, self.next_offset);
        let data_offset = self.next_offset + 2;
        let Some(byte_len) = (count as usize).checked_mul(4) else {
            self.remaining = 0;
            return Some(Err(Error::ShortBuffer));
        };
        let Some(next_offset) = data_offset.checked_add(byte_len) else {
            self.remaining = 0;
            return Some(Err(Error::ShortBuffer));
        };
        if next_offset > tags_end {
            self.remaining = 0;
            return Some(Err(Error::ShortBuffer));
        }

        self.remaining -= 1;
        self.next_offset = next_offset;
        Some(Ok(Tag {
            note: self.note,
            data_offset,
            count,
        }))
    }
}

/// Borrowed view over one tag.
#[derive(Clone, Copy)]
pub struct Tag<'a> {
    note: NdbNote<'a>,
    data_offset: usize,
    count: u16,
}

impl<'a> Tag<'a> {
    /// Return the number of elements in this tag.
    pub fn len(&self) -> u16 {
        self.count
    }

    /// Return true when this tag has no elements.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Return the element at `index`.
    pub fn get(&self, index: u16) -> Option<Result<TagElement<'a>, Error>> {
        (index < self.count).then(|| {
            self.note
                .packed_str(element_offset(self.data_offset, index))
        })
    }

    /// Return the tag name when it is a single byte, such as `b'p'` or `b'e'`.
    ///
    /// This reads the packed name without building a [`TagElement`] or checking UTF-8 when the
    /// name is stored inline, which is how [`NdbNoteBuf`] stores names of up to two bytes.
    pub fn letter(&self) -> Option<u8> {
        if self.count == 0 {
            return None;
        }
        match read_u32(self.note.bytes, self.data_offset).to_le_bytes() {
            [byte, 0, _, PACKED_STR] if byte != 0 => Some(byte),
            [_, _, _, 0] => single_byte(self.note.packed_str(self.data_offset).ok()?),
            _ => None,
        }
    }

    /// Iterate over tag elements in storage order.
    pub fn elements(&self) -> TagElements<'a> {
        TagElements {
            note: self.note,
            next_offset: self.data_offset,
            remaining: self.count,
        }
    }
}

/// Iterator over elements in a [`Tag`].
pub struct TagElements<'a> {
    note: NdbNote<'a>,
    next_offset: usize,
    remaining: u16,
}

impl<'a> Iterator for TagElements<'a> {
    type Item = Result<TagElement<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        // Tags::next checked that all elements fit before the strings table.
        let offset = self.next_offset;
        self.next_offset += 4;
        self.remaining -= 1;
        Some(self.note.packed_str(offset))
    }
}

fn element_offset(data_offset: usize, index: u16) -> usize {
    data_offset + 4 * usize::from(index)
}

/// The byte of a one-byte text element. Other writers may store short names in the strings table.
fn single_byte(elem: TagElement<'_>) -> Option<u8> {
    match elem {
        TagElement::Text(text) => match text.as_bytes() {
            &[byte] => Some(byte),
            _ => None,
        },
        TagElement::Id(_) => None,
    }
}

/// A borrowed tag element.
///
/// A 64-character lowercase hex tag element is packed as a binary [`Id`] when `NdbNoteBuf` builds a note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TagElement<'a> {
    /// UTF-8 text stored inline or in the strings table.
    Text(&'a str),

    /// A packed 32-byte ID.
    Id(&'a Id),
}

impl<'a> TagElement<'a> {
    /// Return text for [`TagElement::Text`].
    pub fn as_str(&self) -> Result<&'a str, Error> {
        match self {
            Self::Text(str) => Ok(str),
            Self::Id(_) => Err(Error::InvalidPackedFlag(PACKED_ID)),
        }
    }

    /// Return the JSON string value for this tag element.
    ///
    /// Packed IDs are encoded as lowercase hex strings.
    pub fn to_json_string(&self) -> Result<String, Error> {
        match self {
            Self::Text(str) => Ok((*str).to_owned()),
            Self::Id(id) => {
                let mut out = String::with_capacity(64);
                push_hex(&mut out, id);
                Ok(out)
            }
        }
    }
}

/// Owned packed `ndb_note` bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NdbNoteBuf {
    bytes: Box<[u8]>,
}

impl NdbNoteBuf {
    /// Parse a raw Nostr event JSON object and encode it as packed `ndb_note` bytes.
    ///
    /// WebSocket envelopes such as `["EVENT", ...]` are not accepted.
    /// Skipped field values may contain up to 128 nested arrays and objects.
    pub fn from_json(json: &str) -> Result<Self, Error> {
        let event = ParsedEvent::from_json(json)?;
        Builder::build(
            &event.id,
            &event.pubkey,
            &event.sig,
            event.created_at,
            event.kind,
            event.tags.iter(),
            &event.content,
        )
    }

    /// Encode an owned event as packed `ndb_note` bytes.
    pub fn from_event(event: &Event) -> Result<Self, Error> {
        Self::from_event_ref(&event.as_event_ref())
    }

    /// Encode borrowed event fields as packed `ndb_note` bytes.
    ///
    /// ```
    /// use ndb_note_rs::{EventRef, NdbNoteBuf, TagElement};
    ///
    /// let tags = [["t", "nostr"], ["p", "ab"]];
    /// let note_buf = NdbNoteBuf::from_event_ref(&EventRef {
    ///     id: &[0; 32],
    ///     pubkey: &[1; 32],
    ///     sig: &[2; 64],
    ///     created_at: 1_700_000_000,
    ///     kind: 1,
    ///     tags: &tags,
    ///     content: "hello",
    /// })?;
    /// let tag = note_buf.as_ndb_note().tags().next().unwrap()?;
    /// assert_eq!(tag.get(1), Some(Ok(TagElement::Text("nostr"))));
    /// # Ok::<(), ndb_note_rs::Error>(())
    /// ```
    pub fn from_event_ref<T: AsRef<[S]>, S: AsRef<str>>(
        event: &EventRef<'_, T>,
    ) -> Result<Self, Error> {
        Builder::build(
            event.id,
            event.pubkey,
            event.sig,
            event.created_at,
            event.kind,
            event.tags.iter().map(AsRef::as_ref),
            event.content,
        )
    }

    /// Validate and take ownership of existing packed `ndb_note` bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Error> {
        NdbNote::from_bytes(&bytes)?;
        Ok(Self {
            bytes: bytes.into_boxed_slice(),
        })
    }

    /// Borrow this buffer as an [`NdbNote`].
    pub fn as_ndb_note(&self) -> NdbNote<'_> {
        NdbNote { bytes: &self.bytes }
    }

    /// Borrow this buffer as a trusted fast-path note.
    pub fn as_trusted_ndb_note(&self) -> TrustedNdbNote<'_> {
        TrustedNdbNote { bytes: &self.bytes }
    }

    /// Return the owned packed bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume the buffer and return packed bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes.into_vec()
    }
}

/// Bytes `value` takes in the strings table, counting a 64-byte tag value as a packed ID.
///
/// A 64-byte value that is not lowercase hex takes 65 bytes instead and grows the buffer once.
fn table_len_hint(value: &str, pack_ids: bool) -> usize {
    match value.len() {
        0..=2 => 0,
        64 if pack_ids => 32,
        len => len + 1,
    }
}

/// Writes a note into one buffer sized before the first write.
struct Builder {
    bytes: Vec<u8>,
    tags_end: usize,
    cursor: usize,
}

impl Builder {
    fn build<'a, S: AsRef<str> + 'a>(
        id: &Id,
        pubkey: &Pubkey,
        sig: &Sig,
        created_at: u64,
        kind: u32,
        tags: impl ExactSizeIterator<Item = &'a [S]> + Clone,
        content: &str,
    ) -> Result<NdbNoteBuf, Error> {
        let content_len =
            u32::try_from(content.len()).map_err(|_| Error::ValueTooLarge("content"))?;
        let tag_count = u16::try_from(tags.len()).map_err(|_| Error::ValueTooLarge("tags"))?;

        // Check the format limits before allocating: borrowed tags can repeat one long string, so
        // a small input can describe a note far larger than the format allows.
        let too_large = || Error::ValueTooLarge("note");
        let mut tags_end = TAGS_DATA_OFFSET;
        let mut strings_len = table_len_hint(content, false);
        for tag in tags.clone() {
            let tag_len =
                u16::try_from(tag.len()).map_err(|_| Error::ValueTooLarge("tag elements"))?;
            tags_end = tags_end
                .checked_add(2 + 4 * usize::from(tag_len))
                .ok_or_else(too_large)?;
            for elem in tag {
                let hint = table_len_hint(elem.as_ref(), true);
                if hint != 0 && strings_len > OFFSET_MASK as usize {
                    return Err(Error::InvalidOffset(
                        u32::try_from(strings_len).unwrap_or(u32::MAX),
                    ));
                }
                strings_len = strings_len.checked_add(hint).ok_or_else(too_large)?;
            }
        }
        let strings_offset = u32::try_from(tags_end).map_err(|_| Error::ValueTooLarge("tags"))?;
        let len = tags_end
            .checked_add(strings_len)
            .and_then(|len| len.checked_next_multiple_of(8))
            .ok_or_else(too_large)?;

        let mut bytes = Vec::with_capacity(len);
        bytes.resize(tags_end, 0);
        bytes[VERSION_OFFSET] = VERSION;
        bytes[ID_OFFSET..ID_OFFSET + 32].copy_from_slice(id);
        bytes[PUBKEY_OFFSET..PUBKEY_OFFSET + 32].copy_from_slice(pubkey);
        bytes[SIG_OFFSET..SIG_OFFSET + 64].copy_from_slice(sig);
        write_u64(&mut bytes, CREATED_AT_OFFSET, created_at);
        write_u32(&mut bytes, KIND_OFFSET, kind);
        write_u32(&mut bytes, CONTENT_LEN_OFFSET, content_len);
        write_u16(&mut bytes, TAGS_COUNT_OFFSET, tag_count);
        write_u32(&mut bytes, STRINGS_OFFSET, strings_offset);

        let mut builder = Self {
            bytes,
            tags_end,
            cursor: TAGS_DATA_OFFSET,
        };
        let content = builder.pack_text(content)?;
        write_u32(&mut builder.bytes, CONTENT_OFFSET, content);
        for tag in tags {
            let tag_len =
                u16::try_from(tag.len()).map_err(|_| Error::ValueTooLarge("tag elements"))?;
            write_u16(&mut builder.bytes, builder.cursor, tag_len);
            builder.cursor += 2;
            for elem in tag {
                let packed = builder.pack_tag_element(elem.as_ref())?;
                write_u32(&mut builder.bytes, builder.cursor, packed);
                builder.cursor += 4;
            }
        }

        // A caller's AsRef may answer differently on the second pass. Bytes from such a build would
        // break the invariants that TrustedNdbNote relies on, so this check stays in release builds.
        assert_eq!(
            builder.cursor, tags_end,
            "tag lengths changed between passes"
        );
        builder
            .bytes
            .resize(builder.bytes.len().next_multiple_of(8), 0);
        Ok(NdbNoteBuf {
            bytes: builder.bytes.into_boxed_slice(),
        })
    }

    #[inline(always)]
    fn pack_tag_element(&mut self, value: &str) -> Result<u32, Error> {
        // A valid hex ID cannot contain NUL, so only scan text for it.
        if let Some(id) = decode_lower_hex_id(value.as_bytes()) {
            let offset = self.table_offset()?;
            self.bytes.extend_from_slice(&id);
            return Ok(offset | ((PACKED_ID as u32) << 24));
        }
        if value.as_bytes().contains(&0) {
            return Err(Error::NulInTagElement);
        }
        self.pack_text(value)
    }

    // Without this, the builder instantiated for each tag type took up to 1.2x as long.
    #[inline(always)]
    fn pack_text(&mut self, value: &str) -> Result<u32, Error> {
        let bytes = value.as_bytes();
        if bytes.len() <= 2 {
            let mut packed = [0_u8; 4];
            packed[..bytes.len()].copy_from_slice(bytes);
            packed[3] = PACKED_STR;
            return Ok(u32::from_le_bytes(packed));
        }
        let offset = self.table_offset()?;
        self.bytes.extend_from_slice(bytes);
        self.bytes.push(0);
        Ok(offset)
    }

    fn table_offset(&self) -> Result<u32, Error> {
        let offset = u32::try_from(self.bytes.len() - self.tags_end)
            .map_err(|_| Error::InvalidJsonShape("strings table exceeds u32"))?;
        if offset > OFFSET_MASK {
            return Err(Error::InvalidOffset(offset));
        }
        Ok(offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAK_EVENT_JSON: &str = r#"{"kind":1,"id":"245183c1359dd7ed3acb91d058ba09eab7e6b816cc0d853de05f63744fffb34d","pubkey":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","created_at":1700000000,"tags":[["p","79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"],["word","words","w"]],"content":"hello world","sig":"fce531b4caac9434508b18cb286cbfc7c6aa83b535d2f4b346008652bc178672e7c8d87f7a037072bf67ffad5f75cffaa565fdf2dbd81d9cc3c863fe7688c8e1"}"#;

    const NDB_ORDER_EVENT_JSON: &str = r#"{"id":"245183c1359dd7ed3acb91d058ba09eab7e6b816cc0d853de05f63744fffb34d","pubkey":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","created_at":1700000000,"kind":1,"tags":[["p","79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"],["word","words","w"]],"content":"hello world","sig":"fce531b4caac9434508b18cb286cbfc7c6aa83b535d2f4b346008652bc178672e7c8d87f7a037072bf67ffad5f75cffaa565fdf2dbd81d9cc3c863fe7688c8e1"}"#;

    #[test]
    fn parses_json_note() {
        let note_buf = NdbNoteBuf::from_json(NAK_EVENT_JSON).unwrap();
        let note = note_buf.as_ndb_note();

        assert_eq!(note.version(), VERSION);
        assert_eq!(note.created_at(), 1_700_000_000);
        assert_eq!(note.kind(), 1);
        assert_eq!(note.content().unwrap(), "hello world");
        assert_eq!(note.content_len(), "hello world".len() as u32);
        assert_eq!(note.tags().count(), 2);

        let mut tags = note.tags();
        let first = tags.next().unwrap().unwrap();
        assert_eq!(first.len(), 2);
        let first_elems = first.elements().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(first_elems[0], TagElement::Text("p"));
        assert!(matches!(first_elems[1], TagElement::Id(_)));

        let second = tags.next().unwrap().unwrap();
        let second_elems = second
            .elements()
            .map(|elem| elem.unwrap().to_json_string().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(second_elems, ["word", "words", "w"]);
        assert!(tags.next().is_none());
    }

    #[test]
    fn packs_only_lowercase_hex_tags_and_preserves_case() {
        let lower = "ab".repeat(32);
        let upper = "AB".repeat(32);
        let mixed = "Ab".repeat(32);
        let json = NAK_EVENT_JSON.replace(
            r#""word","words","w""#,
            &format!(r#""{lower}","{upper}","{mixed}""#),
        );
        let event = Event::from_json(&json).unwrap();
        for buf in [
            NdbNoteBuf::from_event(&event).unwrap(),
            NdbNoteBuf::from_json(&json).unwrap(),
        ] {
            let note = NdbNote::from_bytes(buf.as_bytes()).unwrap();
            let tag = note.tags().nth(1).unwrap().unwrap();
            let elements = tag.elements().collect::<Result<Vec<_>, _>>().unwrap();
            assert_eq!(elements[0], TagElement::Id(&[0xab; 32]));
            assert_eq!(elements[1], TagElement::Text(&upper));
            assert_eq!(elements[2], TagElement::Text(&mixed));
            assert_eq!(note.to_event().unwrap(), event);
            assert_eq!(
                Event::from_json(&note.to_json_string().unwrap()).unwrap(),
                event
            );
        }
    }

    #[test]
    fn event_ref_copies_without_copy_tags() {
        let event = Event::from_json(NAK_EVENT_JSON).unwrap();
        let view = event.as_event_ref();
        let copy = view;
        assert_eq!(
            NdbNoteBuf::from_event_ref(&view),
            NdbNoteBuf::from_event_ref(&copy)
        );
    }

    #[test]
    fn borrowed_tags_build_the_same_bytes() {
        let event = Event::from_json(NAK_EVENT_JSON).unwrap();
        let tags = event
            .tags
            .iter()
            .map(|tag| tag.iter().map(String::as_str).collect::<Vec<_>>())
            .collect::<Vec<_>>();
        let slices = tags.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let borrowed = NdbNoteBuf::from_event_ref(&EventRef {
            id: &event.id,
            pubkey: &event.pubkey,
            sig: &event.sig,
            created_at: event.created_at,
            kind: event.kind,
            tags: &slices,
            content: &event.content,
        })
        .unwrap();
        assert_eq!(borrowed, NdbNoteBuf::from_event(&event).unwrap());
        assert_eq!(borrowed, NdbNoteBuf::from_json(NAK_EVENT_JSON).unwrap());
    }

    #[test]
    #[should_panic(expected = "tag lengths changed")]
    fn rejects_tags_whose_length_changes_between_passes() {
        use std::cell::Cell;

        /// A tag that reports no elements the first time and three after that.
        struct Shifty(Cell<bool>);
        impl AsRef<[&'static str]> for Shifty {
            fn as_ref(&self) -> &[&'static str] {
                if self.0.replace(true) {
                    &["a", "b", "c"]
                } else {
                    &[]
                }
            }
        }

        let tags = [Shifty(Cell::new(false))];
        let _ = NdbNoteBuf::from_event_ref(&EventRef {
            id: &[0; 32],
            pubkey: &[0; 32],
            sig: &[0; 64],
            created_at: 0,
            kind: 1,
            tags: &tags,
            content: "content longer than twelve bytes",
        });
    }

    #[test]
    fn rejects_unrepresentable_notes_before_allocating() {
        let event = |tags: &[Vec<&str>]| {
            NdbNoteBuf::from_event_ref(&EventRef {
                id: &[0; 32],
                pubkey: &[0; 32],
                sig: &[0; 64],
                created_at: 0,
                kind: 1,
                tags,
                content: "",
            })
        };
        // Each element borrows the same 1 MiB string, so the input stays small while the note
        // would need about 64 GiB.
        let long = "x".repeat(1 << 20);
        let tags = vec![vec![long.as_str(); 1 << 16]];
        assert_eq!(event(&tags), Err(Error::ValueTooLarge("tag elements")));
        let tags = vec![vec![long.as_str(); 1 << 15]];
        assert_eq!(
            event(&tags),
            Err(Error::InvalidOffset(16 * ((1 << 20) + 1)))
        );
    }

    #[test]
    fn serializes_json_in_ndb_order() {
        let note_buf = NdbNoteBuf::from_json(NAK_EVENT_JSON).unwrap();

        assert_eq!(
            note_buf.as_ndb_note().to_json_string().unwrap(),
            NDB_ORDER_EVENT_JSON
        );
    }

    #[test]
    fn write_json_appends_and_restores_on_error() {
        let note_buf = NdbNoteBuf::from_json(NAK_EVENT_JSON).unwrap();
        let mut out = String::from("prefix");
        note_buf.as_ndb_note().write_json(&mut out).unwrap();
        assert_eq!(out, format!("prefix{NDB_ORDER_EVENT_JSON}"));

        let mut bytes = note_buf.into_bytes();
        let content = bytes.windows(5).position(|w| w == b"hello").unwrap();
        bytes[content] = 0xff;
        let invalid = NdbNote { bytes: &bytes };
        let mut out = String::from("prefix");
        assert_eq!(invalid.write_json(&mut out), Err(Error::InvalidUtf8));
        assert_eq!(out, "prefix");
    }

    #[test]
    fn json_capacity_ignores_unused_trailing_bytes() {
        let note_buf = NdbNoteBuf::from_json(NAK_EVENT_JSON).unwrap();
        let mut slot = note_buf.as_bytes().to_vec();
        slot.resize(1 << 20, 0);
        let json = NdbNote::from_bytes(&slot)
            .unwrap()
            .to_json_string()
            .unwrap();
        assert_eq!(json, NDB_ORDER_EVENT_JSON);
        assert!(json.capacity() < 4096, "capacity {}", json.capacity());
    }

    #[test]
    fn preserves_nul_in_inline_and_table_content() {
        for (content, escaped) in [
            ("\0x", r"\u0000x"),
            ("a\0b", r"a\u0000b"),
            ("é\0", r"é\u0000"),
        ] {
            let json = NDB_ORDER_EVENT_JSON.replace("hello world", escaped);
            let mut event = Event::from_json(NAK_EVENT_JSON).unwrap();
            event.content = content.to_owned();
            for buf in [
                NdbNoteBuf::from_event(&event).unwrap(),
                NdbNoteBuf::from_json(&json).unwrap(),
            ] {
                let note = NdbNote::from_bytes(buf.as_bytes()).unwrap();
                assert_eq!(note.content_len() as usize, content.len());
                assert_eq!(note.content().unwrap(), content);
                assert_eq!(note.as_trusted().content(), content);
                assert_eq!(note.to_event().unwrap(), event);
                assert_eq!(note.to_json_string().unwrap(), json);
            }
        }
    }

    #[test]
    fn rejects_nul_in_tag_elements() {
        let id_prefix = "0".repeat(63);
        for (value, escaped) in [
            ("\0x", r"\u0000x"),
            ("a\0b", r"a\u0000b"),
            (&format!("{id_prefix}\0"), &format!(r"{id_prefix}\u0000")),
        ] {
            let mut event = Event::from_json(NAK_EVENT_JSON).unwrap();
            event.tags[1][1] = value.to_owned();
            assert_eq!(NdbNoteBuf::from_event(&event), Err(Error::NulInTagElement));
            let json = NAK_EVENT_JSON.replace("words", escaped);
            assert_eq!(NdbNoteBuf::from_json(&json), Err(Error::NulInTagElement));
        }
    }

    #[test]
    fn validates_content_length_and_terminator_in_both_storage_forms() {
        for content in ["ab", "abc"] {
            let json = NAK_EVENT_JSON.replace("hello world", content);
            let buf = NdbNoteBuf::from_json(&json).unwrap();
            for invalid_len in [1, u32::MAX] {
                let mut bytes = buf.as_bytes().to_vec();
                write_u32(&mut bytes, CONTENT_LEN_OFFSET, invalid_len);
                assert_eq!(
                    NdbNote::from_bytes(&bytes).unwrap_err(),
                    Error::InvalidContentLength
                );
            }
        }
    }

    #[test]
    fn validates_utf8_after_embedded_nul_in_table_content() {
        let json = NAK_EVENT_JSON.replace("hello world", r"a\u0000b");
        let mut bytes = NdbNoteBuf::from_json(&json).unwrap().into_bytes();
        let start = read_u32(&bytes, STRINGS_OFFSET) as usize;
        bytes[start + 2] = 0xff;
        assert_eq!(NdbNote::from_bytes(&bytes).unwrap_err(), Error::InvalidUtf8);
    }

    #[test]
    fn supports_empty_tags() {
        let json = r#"{"kind":1,"id":"245183c1359dd7ed3acb91d058ba09eab7e6b816cc0d853de05f63744fffb34d","pubkey":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","created_at":1700000000,"tags":[],"content":"","sig":"fce531b4caac9434508b18cb286cbfc7c6aa83b535d2f4b346008652bc178672e7c8d87f7a037072bf67ffad5f75cffaa565fdf2dbd81d9cc3c863fe7688c8e1"}"#;

        let note_buf = NdbNoteBuf::from_json(json).unwrap();
        let note = NdbNote::from_bytes(note_buf.as_bytes()).unwrap();

        assert_eq!(note.content().unwrap(), "");
        assert_eq!(note.content_len(), 0);
        assert_eq!(note.tags().count(), 0);
        assert_eq!(note.strings_offset(), note.as_bytes().len());
        assert_eq!(note.as_bytes().len() % 8, 0);
    }

    #[test]
    fn preserves_empty_tags_and_elements_around_escaped_text() {
        let mut event = Event::from_json(NAK_EVENT_JSON).unwrap();
        event.tags = vec![
            vec![],
            vec!["t".into(), "雪\n".into(), "tag".into()],
            vec![],
            vec![],
            vec![String::new()],
            vec![],
        ];
        let buf = NdbNoteBuf::from_event(&event).unwrap();
        let json = buf.as_ndb_note().to_json_string().unwrap();
        assert_eq!(NdbNoteBuf::from_json(&json).unwrap(), buf);
    }

    #[test]
    fn parses_escaped_strings_and_unknown_fields() {
        let json = r#"{
            "unknown": {"nested": [true, false, null, -1, 1.5, {"value": "ignored"}]},
            "\u0069d": "245183c1359dd7ed3acb91d058ba09eab7e6b816cc0d853de05f63744fffb34d",
            "pubkey": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "created_at": 1700000000,
            "kind": 1,
            "tags": [["emoji", "\uD83D\uDE00"], ["quote", "a\\b\"c"]],
            "content": "hello\n\u2603",
            "sig": "fce531b4caac9434508b18cb286cbfc7c6aa83b535d2f4b346008652bc178672e7c8d87f7a037072bf67ffad5f75cffaa565fdf2dbd81d9cc3c863fe7688c8e1"
        }"#;

        let event = NdbNoteBuf::from_json(json)
            .unwrap()
            .as_ndb_note()
            .to_event()
            .unwrap();

        assert_eq!(event.content, "hello\n\u{2603}");
        assert_eq!(event.tags[0], ["emoji", "😀"]);
        assert_eq!(event.tags[1], ["quote", "a\\b\"c"]);
    }

    #[test]
    fn limits_nesting_in_skipped_json_values() {
        let nested = format!("{}null{}", r#"[{"item":"#.repeat(64), "}]".repeat(64));
        let with_extra = |value: &str| {
            NAK_EVENT_JSON.replace(r#""kind":1"#, &format!(r#""extra":{value},"kind":1"#))
        };
        assert_eq!(
            NdbNoteBuf::from_json(&with_extra(&nested)).unwrap(),
            NdbNoteBuf::from_json(NAK_EVENT_JSON).unwrap(),
        );
        for too_deep in [nested.replace("null", "[]"), nested.replace("null", "{}")] {
            assert_eq!(
                NdbNoteBuf::from_json(&with_extra(&too_deep)),
                Err(Error::Json("JSON nesting limit exceeded".into())),
            );
        }
    }

    #[test]
    fn duplicate_json_fields_use_last_value() {
        let json = r#"{"kind":7,"kind":1,"id":"245183c1359dd7ed3acb91d058ba09eab7e6b816cc0d853de05f63744fffb34d","pubkey":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","created_at":1,"created_at":1700000000,"tags":[],"content":"","sig":"fce531b4caac9434508b18cb286cbfc7c6aa83b535d2f4b346008652bc178672e7c8d87f7a037072bf67ffad5f75cffaa565fdf2dbd81d9cc3c863fe7688c8e1"}"#;

        let note_buf = NdbNoteBuf::from_json(json).unwrap();
        let note = note_buf.as_ndb_note();

        assert_eq!(note.kind(), 1);
        assert_eq!(note.created_at(), 1_700_000_000);
    }

    #[test]
    fn validates_strings_offset_even_if_all_values_are_inline() {
        let mut event = Event::from_json(NAK_EVENT_JSON).unwrap();
        event.content.clear();
        event.tags = vec![vec!["t".into()]];
        let mut bytes = NdbNoteBuf::from_event(&event).unwrap().into_bytes();
        for offset in [NOTE_HEADER_LEN as u32 - 1, bytes.len() as u32 + 1] {
            write_u32(&mut bytes, STRINGS_OFFSET, offset);
            assert_eq!(
                NdbNote::from_bytes(&bytes).unwrap_err(),
                Error::InvalidOffset(offset)
            );
        }
    }

    #[test]
    fn tag_count_and_elements_must_fit_before_strings_table() {
        let mut event = Event::from_json(NAK_EVENT_JSON).unwrap();
        event.content = "ok".into();
        event.tags = vec![vec!["t".into()]];
        let mut bytes = NdbNoteBuf::from_event(&event).unwrap().into_bytes();
        let tags_end = read_u32(&bytes, STRINGS_OFFSET);
        assert_eq!(
            NdbNote::from_bytes(&bytes).unwrap().to_event().unwrap(),
            event
        );
        for offset in [TAGS_DATA_OFFSET as u32 + 1, tags_end - 1] {
            write_u32(&mut bytes, STRINGS_OFFSET, offset);
            assert_eq!(NdbNote::from_bytes(&bytes).unwrap_err(), Error::ShortBuffer);
        }
    }

    #[test]
    fn rejects_invalid_version() {
        let mut bytes = vec![0; NOTE_HEADER_LEN];
        bytes[0] = 2;

        assert_eq!(
            NdbNote::from_bytes(&bytes).unwrap_err(),
            Error::InvalidVersion(2)
        );
    }

    #[test]
    fn accepts_escaped_hex_and_rejects_invalid_json_at_the_expected_width() {
        let escaped = NAK_EVENT_JSON
            .replace("245183", r"\u003245183")
            .replace("fce531", r"F\u0063e531");
        assert_eq!(
            NdbNoteBuf::from_json(&escaped).unwrap(),
            NdbNoteBuf::from_json(NAK_EVENT_JSON).unwrap()
        );

        let invalid = NAK_EVENT_JSON.replace("245183", r"2451\x");
        assert!(matches!(
            NdbNoteBuf::from_json(&invalid),
            Err(Error::Json(_))
        ));
    }

    #[test]
    fn rejects_invalid_hex() {
        let json = r#"{"kind":1,"id":"not-hex","pubkey":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","created_at":1700000000,"tags":[["p","79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"],["word","words","w"]],"content":"hello world","sig":"fce531b4caac9434508b18cb286cbfc7c6aa83b535d2f4b346008652bc178672e7c8d87f7a037072bf67ffad5f75cffaa565fdf2dbd81d9cc3c863fe7688c8e1"}"#;

        assert_eq!(NdbNoteBuf::from_json(json), Err(Error::InvalidHex));
    }

    #[test]
    fn rejects_websocket_envelope_json() {
        let json = r#"["EVENT","subid",{"kind":1}]"#;

        assert_eq!(
            NdbNoteBuf::from_json(json),
            Err(Error::InvalidJsonShape("event must be a JSON object"))
        );
    }

    #[test]
    fn rejects_invalid_json_strings() {
        let invalid_escape = r#"{"kind":1,"id":"245183c1359dd7ed3acb91d058ba09eab7e6b816cc0d853de05f63744fffb34d","pubkey":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","created_at":1700000000,"tags":[],"content":"bad\xescape","sig":"fce531b4caac9434508b18cb286cbfc7c6aa83b535d2f4b346008652bc178672e7c8d87f7a037072bf67ffad5f75cffaa565fdf2dbd81d9cc3c863fe7688c8e1"}"#;
        let lone_surrogate = r#"{"kind":1,"id":"245183c1359dd7ed3acb91d058ba09eab7e6b816cc0d853de05f63744fffb34d","pubkey":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","created_at":1700000000,"tags":[],"content":"bad\uD800","sig":"fce531b4caac9434508b18cb286cbfc7c6aa83b535d2f4b346008652bc178672e7c8d87f7a037072bf67ffad5f75cffaa565fdf2dbd81d9cc3c863fe7688c8e1"}"#;
        let trailing = r#"{"kind":1,"id":"245183c1359dd7ed3acb91d058ba09eab7e6b816cc0d853de05f63744fffb34d","pubkey":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","created_at":1700000000,"tags":[],"content":"","sig":"fce531b4caac9434508b18cb286cbfc7c6aa83b535d2f4b346008652bc178672e7c8d87f7a037072bf67ffad5f75cffaa565fdf2dbd81d9cc3c863fe7688c8e1"} garbage"#;

        assert!(matches!(
            NdbNoteBuf::from_json(invalid_escape),
            Err(Error::Json(_))
        ));
        assert!(matches!(
            NdbNoteBuf::from_json(lone_surrogate),
            Err(Error::Json(_))
        ));
        assert!(matches!(
            NdbNoteBuf::from_json(trailing),
            Err(Error::Json(_))
        ));
    }

    #[test]
    fn rejects_raw_control_character_in_json_string() {
        let json = concat!(
            "{\"kind\":1,\"id\":\"245183c1359dd7ed3acb91d058ba09eab7e6b816cc0d853de05f63744fffb34d\",",
            "\"pubkey\":\"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\",",
            "\"created_at\":1700000000,\"tags\":[],\"content\":\"bad ",
            "\u{001f}",
            "\",\"sig\":\"fce531b4caac9434508b18cb286cbfc7c6aa83b535d2f4b346008652bc178672e7c8d87f7a037072bf67ffad5f75cffaa565fdf2dbd81d9cc3c863fe7688c8e1\"}"
        );

        assert!(matches!(NdbNoteBuf::from_json(json), Err(Error::Json(_))));
    }

    #[test]
    fn rejects_kind_exceeding_u32() {
        let json = r#"{"kind":4294967296,"id":"245183c1359dd7ed3acb91d058ba09eab7e6b816cc0d853de05f63744fffb34d","pubkey":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","created_at":1700000000,"tags":[],"content":"","sig":"fce531b4caac9434508b18cb286cbfc7c6aa83b535d2f4b346008652bc178672e7c8d87f7a037072bf67ffad5f75cffaa565fdf2dbd81d9cc3c863fe7688c8e1"}"#;

        assert_eq!(
            NdbNoteBuf::from_json(json),
            Err(Error::InvalidJsonShape("kind exceeds u32"))
        );
    }

    #[test]
    fn rejects_invalid_utf8_in_checked_view() {
        let mut bytes = NdbNoteBuf::from_json(NAK_EVENT_JSON).unwrap().into_bytes();
        let content_offset = bytes
            .windows("hello world".len())
            .position(|window| window == b"hello world")
            .unwrap();
        bytes[content_offset] = 0xff;

        assert_eq!(NdbNote::from_bytes(&bytes).unwrap_err(), Error::InvalidUtf8);
    }

    #[test]
    fn owned_bytes_are_revalidated() {
        let bytes = NdbNoteBuf::from_json(NAK_EVENT_JSON).unwrap().into_bytes();
        let note_buf = NdbNoteBuf::from_bytes(bytes).unwrap();
        let note = note_buf.as_ndb_note();
        let tag = note.tags().next().unwrap().unwrap();
        let elems = tag.elements().collect::<Result<Vec<_>, _>>().unwrap();

        assert_eq!(elems[0], TagElement::Text("p"));
        assert!(matches!(elems[1], TagElement::Id(_)));
    }

    #[test]
    fn letter_reads_single_byte_names() {
        let id = "ab".repeat(32);
        let mut event = Event::from_json(NAK_EVENT_JSON).unwrap();
        event.tags = [
            vec!["p", "x"],
            vec!["ab"],
            vec![""],
            vec![&id],
            vec!["pxx"],
            vec![],
        ]
        .iter()
        .map(|tag| tag.iter().map(|e| (*e).to_owned()).collect())
        .collect();
        let mut bytes = NdbNoteBuf::from_event(&event).unwrap().into_bytes();
        let expected = [Some(b'p'), None, None, None, None, None];
        let note = NdbNote::from_bytes(&bytes).unwrap();
        let letters = note.tags().map(|t| t.unwrap().letter()).collect::<Vec<_>>();
        assert_eq!(letters, expected);
        let letters = note
            .as_trusted()
            .tags()
            .map(|t| t.letter())
            .collect::<Vec<_>>();
        assert_eq!(letters, expected);

        // Another writer may put a one-byte name in the strings table: "pxx\0" becomes "p\0x\0".
        let at = bytes.windows(4).position(|w| w == b"pxx\0").unwrap();
        bytes[at + 1] = 0;
        let note = NdbNote::from_bytes(&bytes).unwrap();
        let tag = note.tags().nth(4).unwrap().unwrap();
        assert_eq!(tag.elements().next(), Some(Ok(TagElement::Text("p"))));
        assert_eq!(tag.letter(), Some(b'p'));
        assert_eq!(
            note.as_trusted().tags().nth(4).unwrap().letter(),
            Some(b'p')
        );
    }

    #[test]
    fn get_matches_elements() {
        let note_buf = NdbNoteBuf::from_json(NAK_EVENT_JSON).unwrap();
        let note = note_buf.as_ndb_note();
        for (tag, trusted) in note.tags().zip(note.as_trusted().tags()) {
            let tag = tag.unwrap();
            for index in 0..=tag.len() {
                let expected = tag.elements().nth(index.into());
                assert_eq!(tag.get(index), expected);
                assert_eq!(trusted.get(index), expected.map(Result::unwrap));
            }
        }
    }

    #[test]
    fn trusted_view_reads_validated_bytes() {
        let note_buf = NdbNoteBuf::from_json(NAK_EVENT_JSON).unwrap();
        let note = note_buf.as_trusted_ndb_note();

        assert_eq!(note.kind(), 1);
        assert_eq!(note.content(), "hello world");
        assert_eq!(note.tags().count(), 2);

        let mut tags = note.tags();
        let first = tags.next().unwrap();
        let elems = first.elements().collect::<Vec<_>>();
        assert_eq!(elems[0], TagElement::Text("p"));
        assert!(matches!(elems[1], TagElement::Id(_)));
    }
}
