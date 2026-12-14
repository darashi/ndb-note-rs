use crate::error::Error;
use crate::event::{Id, ParsedEvent, Pubkey, Sig};
use crate::util::{decode_hex, hex_digit};
use alloc::borrow::{Cow, ToOwned};
use alloc::string::String;
use alloc::vec::Vec;

const MAX_SKIPPED_DEPTH: usize = 128;

pub(super) fn parse(json: &str) -> Result<ParsedEvent<'_>, Error> {
    EventParser::new(json).parse()
}

#[derive(Default)]
struct EventFields<'a> {
    id: Option<Id>,
    pubkey: Option<Pubkey>,
    sig: Option<Sig>,
    created_at: Option<u64>,
    kind: Option<u32>,
    tags: Option<Vec<Vec<Cow<'a, str>>>>,
    content: Option<Cow<'a, str>>,
}

struct EventParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

struct Number {
    is_negative: bool,
    is_integer: bool,
    digits_start: usize,
    digits_end: usize,
}

impl<'a> EventParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn parse(mut self) -> Result<ParsedEvent<'a>, Error> {
        self.skip_ws();
        if !self.consume_byte(b'{') {
            return Err(Error::InvalidJsonShape("event must be a JSON object"));
        }

        let mut fields = EventFields::default();
        self.skip_ws();
        if !self.consume_byte(b'}') {
            loop {
                self.skip_ws();
                let key = self.parse_string()?;
                self.skip_ws();
                self.expect_byte(b':')?;
                self.skip_ws();

                match key.as_ref() {
                    "id" => fields.id = self.parse_hex::<32>()?,
                    "pubkey" => fields.pubkey = self.parse_hex::<32>()?,
                    "sig" => fields.sig = self.parse_hex::<64>()?,
                    "created_at" => fields.created_at = self.parse_u64_value()?,
                    "kind" => fields.kind = self.parse_kind_value()?,
                    "tags" => fields.tags = Some(self.parse_tags()?),
                    "content" => fields.content = self.parse_string_value()?,
                    _ => self.skip_value(0)?,
                }

                self.skip_ws();
                if self.consume_byte(b',') {
                    continue;
                }
                self.expect_byte(b'}')?;
                break;
            }
        }

        self.skip_ws();
        if !self.is_eof() {
            return Err(json_error("trailing characters"));
        }

        self.finish(fields)
    }

    fn finish(&self, fields: EventFields<'a>) -> Result<ParsedEvent<'a>, Error> {
        let id = fields.id.ok_or(Error::MissingField("id"))?;
        let pubkey = fields.pubkey.ok_or(Error::MissingField("pubkey"))?;
        let sig = fields.sig.ok_or(Error::MissingField("sig"))?;
        let created_at = fields.created_at.ok_or(Error::MissingField("created_at"))?;
        let kind = fields.kind.ok_or(Error::MissingField("kind"))?;
        let tags = fields.tags.ok_or(Error::MissingField("tags"))?;
        let content = fields.content.ok_or(Error::MissingField("content"))?;

        Ok(ParsedEvent {
            id,
            pubkey,
            sig,
            created_at,
            kind,
            tags,
            content,
        })
    }

    fn parse_tags(&mut self) -> Result<Vec<Vec<Cow<'a, str>>>, Error> {
        if !self.consume_byte(b'[') {
            return Err(Error::InvalidJsonShape("tags must be an array"));
        }

        let mut tags = Vec::new();
        self.skip_ws();
        if self.consume_byte(b']') {
            return Ok(tags);
        }

        loop {
            self.skip_ws();
            if !self.consume_byte(b'[') {
                return Err(Error::InvalidJsonShape("each tag must be an array"));
            }

            let mut elems = Vec::new();
            self.skip_ws();
            if !self.consume_byte(b']') {
                loop {
                    self.skip_ws();
                    if self.peek_byte() != Some(b'"') {
                        return Err(Error::InvalidJsonShape("tag elements must be strings"));
                    }
                    elems.push(self.parse_string()?);
                    self.skip_ws();
                    if self.consume_byte(b',') {
                        continue;
                    }
                    self.expect_byte(b']')?;
                    break;
                }
            }
            tags.push(elems);

            self.skip_ws();
            if self.consume_byte(b',') {
                continue;
            }
            self.expect_byte(b']')?;
            break;
        }

        Ok(tags)
    }

    fn parse_hex<const N: usize>(&mut self) -> Result<Option<[u8; N]>, Error> {
        if self.peek_byte() != Some(b'"') {
            self.skip_value(0)?;
            return Ok(None);
        }
        // Valid hex contains no escapes or delimiters. Decode it in one pass when
        // the closing quote is at the expected byte offset.
        let start = self.pos + 1;
        let end = start + N * 2;
        if self.bytes.get(end) == Some(&b'"')
            && let Ok(bytes) = decode_hex(&self.input[start..end])
        {
            self.pos = end + 1;
            return Ok(Some(bytes));
        }
        let value = self.parse_string()?;
        decode_hex(&value).map(Some)
    }

    fn parse_string_value(&mut self) -> Result<Option<Cow<'a, str>>, Error> {
        if self.peek_byte() != Some(b'"') {
            self.skip_value(0)?;
            return Ok(None);
        }
        Ok(Some(self.parse_string()?))
    }

    fn parse_kind_value(&mut self) -> Result<Option<u32>, Error> {
        let Some(value) = self.parse_u64_value()? else {
            return Ok(None);
        };
        Ok(Some(u32::try_from(value).map_err(|_| {
            Error::InvalidJsonShape("kind exceeds u32")
        })?))
    }

    fn parse_u64_value(&mut self) -> Result<Option<u64>, Error> {
        match self.peek_byte() {
            Some(b'-' | b'0'..=b'9') => self.parse_u64_number_value(),
            Some(_) => {
                self.skip_value(0)?;
                Ok(None)
            }
            None => Err(json_error("expected JSON value")),
        }
    }

    fn parse_u64_number_value(&mut self) -> Result<Option<u64>, Error> {
        let number = self.parse_number()?;
        if number.is_negative || !number.is_integer {
            return Ok(None);
        }

        let mut value = 0_u64;
        for byte in &self.bytes[number.digits_start..number.digits_end] {
            let digit = (byte - b'0') as u64;
            let Some(next) = value
                .checked_mul(10)
                .and_then(|value| value.checked_add(digit))
            else {
                return Ok(None);
            };
            value = next;
        }
        Ok(Some(value))
    }

    fn parse_string(&mut self) -> Result<Cow<'a, str>, Error> {
        self.expect_byte(b'"')?;
        let start = self.pos;
        let mut segment_start = start;
        let mut out: Option<String> = None;

        loop {
            let byte = self
                .peek_byte()
                .ok_or_else(|| json_error("unterminated string"))?;
            match byte {
                b'"' => {
                    let end = self.pos;
                    self.pos += 1;
                    return Ok(match out {
                        Some(mut out) => {
                            out.push_str(&self.input[segment_start..end]);
                            Cow::Owned(out)
                        }
                        None => Cow::Borrowed(&self.input[start..end]),
                    });
                }
                b'\\' => {
                    let out = out.get_or_insert_with(String::new);
                    out.push_str(&self.input[segment_start..self.pos]);
                    self.pos += 1;
                    let ch = self.parse_escape()?;
                    out.push(ch);
                    segment_start = self.pos;
                }
                0x00..=0x1f => return Err(json_error("control character in string")),
                _ => {
                    self.pos += 1;
                }
            }
        }
    }

    fn parse_escape(&mut self) -> Result<char, Error> {
        let byte = self
            .next_byte()
            .ok_or_else(|| json_error("unterminated escape"))?;
        match byte {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'/' => Ok('/'),
            b'b' => Ok('\u{0008}'),
            b'f' => Ok('\u{000c}'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => {
                let code = self.parse_hex_escape()?;
                if is_high_surrogate(code) {
                    self.expect_byte(b'\\')?;
                    self.expect_byte(b'u')?;
                    let low = self.parse_hex_escape()?;
                    if !is_low_surrogate(low) {
                        return Err(json_error("invalid unicode surrogate pair"));
                    }
                    let scalar =
                        0x1_0000 + (((code as u32) - 0xd800) << 10) + ((low as u32) - 0xdc00);
                    char::from_u32(scalar).ok_or_else(|| json_error("invalid unicode scalar"))
                } else if is_low_surrogate(code) {
                    Err(json_error("lone unicode surrogate"))
                } else {
                    char::from_u32(code as u32).ok_or_else(|| json_error("invalid unicode scalar"))
                }
            }
            _ => Err(json_error("invalid escape")),
        }
    }

    fn parse_hex_escape(&mut self) -> Result<u16, Error> {
        let mut value = 0_u16;
        for _ in 0..4 {
            let byte = self
                .next_byte()
                .ok_or_else(|| json_error("incomplete unicode escape"))?;
            let Some(digit) = hex_digit(byte) else {
                return Err(json_error("invalid unicode escape"));
            };
            value = (value << 4) | digit as u16;
        }
        Ok(value)
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), Error> {
        self.skip_ws();
        match self.peek_byte() {
            Some(b'{' | b'[') if depth == MAX_SKIPPED_DEPTH => {
                Err(json_error("JSON nesting limit exceeded"))
            }
            Some(b'{') => self.skip_object(depth + 1),
            Some(b'[') => self.skip_array(depth + 1),
            Some(b'"') => self.skip_string(),
            Some(b't') => self.expect_literal(b"true"),
            Some(b'f') => self.expect_literal(b"false"),
            Some(b'n') => self.expect_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.skip_number(),
            _ => Err(json_error("expected JSON value")),
        }
    }

    fn skip_object(&mut self, depth: usize) -> Result<(), Error> {
        self.expect_byte(b'{')?;
        self.skip_ws();
        if self.consume_byte(b'}') {
            return Ok(());
        }

        loop {
            self.skip_ws();
            self.skip_string()?;
            self.skip_ws();
            self.expect_byte(b':')?;
            self.skip_value(depth)?;
            self.skip_ws();
            if self.consume_byte(b',') {
                continue;
            }
            self.expect_byte(b'}')?;
            return Ok(());
        }
    }

    fn skip_array(&mut self, depth: usize) -> Result<(), Error> {
        self.expect_byte(b'[')?;
        self.skip_ws();
        if self.consume_byte(b']') {
            return Ok(());
        }

        loop {
            self.skip_value(depth)?;
            self.skip_ws();
            if self.consume_byte(b',') {
                continue;
            }
            self.expect_byte(b']')?;
            return Ok(());
        }
    }

    fn skip_string(&mut self) -> Result<(), Error> {
        self.expect_byte(b'"')?;
        loop {
            let byte = self
                .next_byte()
                .ok_or_else(|| json_error("unterminated string"))?;
            match byte {
                b'"' => return Ok(()),
                b'\\' => {
                    let byte = self
                        .next_byte()
                        .ok_or_else(|| json_error("unterminated escape"))?;
                    match byte {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            let code = self.parse_hex_escape()?;
                            if is_high_surrogate(code) {
                                self.expect_byte(b'\\')?;
                                self.expect_byte(b'u')?;
                                let low = self.parse_hex_escape()?;
                                if !is_low_surrogate(low) {
                                    return Err(json_error("invalid unicode surrogate pair"));
                                }
                            } else if is_low_surrogate(code) {
                                return Err(json_error("lone unicode surrogate"));
                            }
                        }
                        _ => return Err(json_error("invalid escape")),
                    }
                }
                0x00..=0x1f => return Err(json_error("control character in string")),
                _ => {}
            }
        }
    }

    fn skip_number(&mut self) -> Result<(), Error> {
        let _ = self.parse_number()?;
        Ok(())
    }

    fn parse_number(&mut self) -> Result<Number, Error> {
        let is_negative = self.consume_byte(b'-');
        let digits_start = self.pos;
        match self.peek_byte() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                    return Err(json_error("leading zero in number"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(json_error("invalid number")),
        }
        let digits_end = self.pos;

        let mut is_integer = true;
        if self.consume_byte(b'.') {
            is_integer = false;
            if !matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                return Err(json_error("invalid number fraction"));
            }
            while matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if self.consume_byte(b'e') || self.consume_byte(b'E') {
            is_integer = false;
            let _ = self.consume_byte(b'+') || self.consume_byte(b'-');
            if !matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                return Err(json_error("invalid number exponent"));
            }
            while matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        Ok(Number {
            is_negative,
            is_integer,
            digits_start,
            digits_end,
        })
    }

    fn expect_literal(&mut self, literal: &[u8]) -> Result<(), Error> {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Ok(())
        } else {
            Err(json_error("invalid literal"))
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), Error> {
        if self.consume_byte(expected) {
            Ok(())
        } else {
            Err(json_error("unexpected character"))
        }
    }

    fn consume_byte(&mut self, expected: u8) -> bool {
        if self.peek_byte() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn next_byte(&mut self) -> Option<u8> {
        let byte = self.peek_byte()?;
        self.pos += 1;
        Some(byte)
    }

    fn peek_byte(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek_byte(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.pos += 1;
        }
    }

    fn is_eof(&self) -> bool {
        self.pos == self.bytes.len()
    }
}

fn json_error(msg: &'static str) -> Error {
    Error::Json(msg.to_owned())
}

fn is_high_surrogate(code: u16) -> bool {
    (0xd800..=0xdbff).contains(&code)
}

fn is_low_surrogate(code: u16) -> bool {
    (0xdc00..=0xdfff).contains(&code)
}
