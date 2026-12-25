//! A reader for BER-TLV data objects as ISO/IEC 7816-4 restricts them: tag fields of one to three bytes and
//! length fields of one to five bytes. It reads; it does not build.
//!
//! Source: ISO/IEC 7816-4:2005 §5.2.2, §5.2.2.1 (Table 7), §5.2.2.2 (Table 8), read from the PDF with
//! `pdftotext -raw`. Bytes of `00` before, between and after data objects are padding (§5.2.2.1), and by default so
//! are bytes of `FF`: the value is invalid as the first byte of a tag field "unless the data coding byte says
//! otherwise" (§5.2.2.1; Table 87, bit 5). [`TlvObjects::with_ff_tags`] takes that declaration. The reader skips
//! padding between the objects of whatever bytes it is given; it does not refuse the padding that §5.2.2.1
//! prohibits inside a template's value field.

use core::fmt;

/// A BER-TLV data object: its tag field as a number (`5F52` is `0x5F52`) and its value bytes.
///
/// Source: ISO/IEC 7816-4:2005 §5.2.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tlv<'a> {
    /// The tag field, one to three bytes, most significant first.
    pub tag: u32,
    /// The value field; empty when the length is zero.
    pub value: &'a [u8],
}

impl Tlv<'_> {
    /// Whether the encoding bit (bit 6 of the first tag byte) says constructed, so the value is itself BER-TLV.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.2.2.1 (Table 7).
    #[must_use]
    pub const fn is_constructed(&self) -> bool {
        let bytes = self.tag.to_be_bytes();
        let first = if self.tag > 0xFFFF {
            bytes[1]
        } else if self.tag > 0xFF {
            bytes[2]
        } else {
            bytes[3]
        };
        first & 0x20 != 0
    }
}

/// Why a BER-TLV data object did not parse.
///
/// Source: ISO/IEC 7816-4:2005 §5.2.2.1, §5.2.2.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlvError {
    /// The tag, the length or the value runs past the end of the bytes.
    Truncated,
    /// The second byte of a tag field is invalid: `00` to `1E` and `80` (§5.2.2.1).
    InvalidTagByte(u8),
    /// A tag field of more than three bytes: "reserved for future use" (§5.2.2.1).
    TagTooLong,
    /// The first byte of a length field is `80` ("indefinite", not used) or `85` to `FF` (§5.2.2.2).
    InvalidLengthByte(u8),
}

impl fmt::Display for TlvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Truncated => f.write_str("BER-TLV data object runs past the end of the bytes"),
            Self::InvalidTagByte(b) => {
                write!(f, "{b:02X} is invalid as the second byte of a tag field")
            }
            Self::TagTooLong => f.write_str("tag field of more than three bytes"),
            Self::InvalidLengthByte(b) => {
                write!(f, "{b:02X} is invalid as the first byte of a length field")
            }
        }
    }
}

impl core::error::Error for TlvError {}

/// The BER-TLV data objects in `bytes`, in order. After an error the iterator ends.
///
/// Source: ISO/IEC 7816-4:2005 §5.2.2.
#[must_use]
pub const fn tlv_objects(bytes: &[u8]) -> TlvObjects<'_> {
    TlvObjects {
        rest: bytes,
        ff_tags: false,
    }
}

/// The iterator [`tlv_objects`] returns.
#[derive(Clone, Debug)]
pub struct TlvObjects<'a> {
    rest: &'a [u8],
    ff_tags: bool,
}

impl<'a> TlvObjects<'a> {
    /// Reads `FF` as the first byte of a long private constructed tag field, not as padding: for a card whose
    /// data coding byte says it is valid (`DataCodingByte::ff_is_valid_tag_start`).
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.2.2.1, Table 87 (bit 5).
    #[must_use]
    pub const fn with_ff_tags(mut self) -> Self {
        self.ff_tags = true;
        self
    }

    fn read(&mut self) -> Result<Option<Tlv<'a>>, TlvError> {
        // Padding between objects.
        while let [first, tail @ ..] = self.rest {
            if *first != 0x00 && (*first != 0xFF || self.ff_tags) {
                break;
            }
            self.rest = tail;
        }
        let [first, rest @ ..] = self.rest else {
            return Ok(None);
        };
        let mut tag = u32::from(*first);
        let mut rest = rest;
        if first & 0x1F == 0x1F {
            let (&second, tail) = rest.split_first().ok_or(TlvError::Truncated)?;
            rest = tail;
            tag = (tag << 8) | u32::from(second);
            match second {
                0x00..=0x1E | 0x80 => return Err(TlvError::InvalidTagByte(second)),
                0x1F..=0x7F => {}
                0x81..=0xFF => {
                    let (&third, tail) = rest.split_first().ok_or(TlvError::Truncated)?;
                    if third & 0x80 != 0 {
                        return Err(TlvError::TagTooLong);
                    }
                    rest = tail;
                    tag = (tag << 8) | u32::from(third);
                }
            }
        }
        let (&len0, tail) = rest.split_first().ok_or(TlvError::Truncated)?;
        rest = tail;
        let len = match len0 {
            0x00..=0x7F => usize::from(len0),
            0x81..=0x84 => {
                let n = usize::from(len0 & 0x0F);
                let bytes = rest.get(..n).ok_or(TlvError::Truncated)?;
                rest = &rest[n..];
                let mut len = 0u64;
                for &b in bytes {
                    len = (len << 8) | u64::from(b);
                }
                usize::try_from(len).map_err(|_| TlvError::Truncated)?
            }
            _ => return Err(TlvError::InvalidLengthByte(len0)),
        };
        let value = rest.get(..len).ok_or(TlvError::Truncated)?;
        self.rest = &rest[len..];
        Ok(Some(Tlv { tag, value }))
    }
}

impl<'a> Iterator for TlvObjects<'a> {
    type Item = Result<Tlv<'a>, TlvError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.read() {
            Ok(Some(tlv)) => Some(Ok(tlv)),
            Ok(None) => None,
            Err(e) => {
                self.rest = &[];
                Some(Err(e))
            }
        }
    }
}
