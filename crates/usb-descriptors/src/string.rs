//! String descriptors.

use crate::{DescriptorType, Error, Kind, RawDescriptor, RawDescriptors};

/// String descriptor. USB 2.0 §9.6.7 Tables 9-15 and 9-16.
///
/// The same layout serves string descriptor zero (an array of 16-bit LANGIDs) and every other
/// string (UTF-16LE, not NUL-terminated); the caller knows which index it asked for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StringDescriptor<'a>(&'a [u8]);

impl<'a> StringDescriptor<'a> {
    /// Smallest `bLength`: the two-byte header. USB 2.0 §9.6.7.
    pub const MIN_LEN: u8 = 2;

    /// Interprets one framed descriptor.
    ///
    /// # Errors
    ///
    /// `BadType` unless the type byte is 3; `BadLength` when `bLength` is below 2 or the
    /// payload (`bLength - 2`) is odd, which is a crate rule, not a quoted one: a half code
    /// unit cannot be decoded.
    pub fn parse(raw: RawDescriptor<'a>) -> Result<Self, Error> {
        if raw.descriptor_type != DescriptorType::STRING {
            return Err(Error::BadType {
                offset: raw.offset,
                found: raw.descriptor_type.0,
                expected: DescriptorType::STRING,
            });
        }
        if raw.bytes.len() < 2 || raw.bytes.len() % 2 != 0 {
            return Err(Error::BadLength {
                offset: raw.offset,
                kind: Kind::String,
                b_length: raw.b_length(),
                min: 2,
            });
        }
        Ok(Self(raw.bytes))
    }

    /// Parses the first descriptor found at the start of `bytes`.
    ///
    /// # Errors
    ///
    /// Framing errors of [`RawDescriptors`], or those of [`parse`](Self::parse).
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, Error> {
        match RawDescriptors::new(bytes).next() {
            Some(Ok(raw)) => Self::parse(raw),
            Some(Err(e)) => Err(e),
            None => Err(Error::Truncated {
                offset: 0,
                needed: 2,
                available: 0,
            }),
        }
    }

    /// The payload after the header, `bLength - 2` bytes. USB 2.0 §9.6.7.
    #[must_use]
    pub fn payload(&self) -> &'a [u8] {
        &self.0[2..]
    }

    fn units(&self) -> impl Iterator<Item = u16> + 'a {
        self.payload()
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
    }

    /// The LANGID codes of string descriptor zero, one per two payload bytes.
    /// Meaningful only for index 0. USB 2.0 §9.6.7 Table 9-15.
    pub fn lang_ids(&self) -> impl Iterator<Item = u16> + 'a {
        self.units()
    }

    /// The text of a string descriptor, decoded as UTF-16LE; unpaired surrogates become
    /// U+FFFD. Meaningful only for index 1 and up. USB 2.0 §9.6.7 Table 9-16.
    pub fn chars(&self) -> impl Iterator<Item = char> + 'a {
        char::decode_utf16(self.units()).map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
    }
}
