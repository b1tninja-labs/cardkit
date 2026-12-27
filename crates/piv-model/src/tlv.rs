//! The little BER-TLV reading and writing that the four templates of this crate need. Private: this is
//! not a TLV codec for callers.
//!
//! Tag fields are one to three bytes and the padding bytes `00` and `FF` may surround a template but
//! not lie inside it (ISO/IEC 7816-4:2005 §5.2.2.1; `FF` unless the card declares otherwise, which is
//! not looked for). Crate policy: a length is the short form or `81` to `84` followed by that many bytes,
//! minimal or not. Builders write one or two tag bytes, the shortest length form and no padding, with
//! values of at most 65535 bytes.

/// The longest value a builder writes.
const MAX_VALUE_LEN: usize = 0xFFFF;

/// Why a template was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum TemplateError {
    /// The data ends inside a tag, a length or a value.
    Truncated,
    /// A padding byte inside a template, a tag of more than three bytes or an invalid second byte.
    BadTag,
    /// A length field that is indefinite, reserved or does not fit in `usize`.
    BadLength,
    /// The data starts with a tag other than the template's.
    WrongTemplate(u32),
    /// Bytes follow the template.
    TrailingData,
    /// A data object the template's table does not list.
    UnknownTag(u32),
    /// A data object that may appear once appears again.
    Duplicate(u32),
    /// A mandatory data object is absent.
    Missing(u32),
    /// A data object's value has a length or content the standard does not allow.
    BadValue(u32),
}

/// Why a template could not be written. Nothing is written to the buffer then.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum BuildError {
    /// The buffer is shorter than the encoding, which is `needed` bytes.
    BufferTooSmall {
        /// The length of the whole encoding.
        needed: usize,
    },
    /// A value or a template is longer than 65535 bytes.
    TooLong,
    /// A data object that its parser does not accept empty was given an empty value.
    EmptyValue,
    /// A value was given for a data object that the template's mechanism does not take.
    UnexpectedValue,
}

/// The first data object of `data`: its tag, its value and what follows.
pub(crate) fn next(data: &[u8]) -> Result<(u32, &[u8], &[u8]), TemplateError> {
    let (&first, mut rest) = data.split_first().ok_or(TemplateError::Truncated)?;
    if is_padding(first) {
        return Err(TemplateError::BadTag);
    }
    let mut tag = u32::from(first);
    if first & 0x1F == 0x1F {
        let (&second, tail) = rest.split_first().ok_or(TemplateError::Truncated)?;
        // ISO/IEC 7816-4:2005 §5.2.2.1: `00` to `1E` and `80` are invalid.
        if second <= 0x1E || second == 0x80 {
            return Err(TemplateError::BadTag);
        }
        tag = (tag << 8) | u32::from(second);
        rest = tail;
        if second & 0x80 != 0 {
            let (&third, tail) = rest.split_first().ok_or(TemplateError::Truncated)?;
            if third & 0x80 != 0 {
                return Err(TemplateError::BadTag);
            }
            tag = (tag << 8) | u32::from(third);
            rest = tail;
        }
    }
    let (&length, mut rest) = rest.split_first().ok_or(TemplateError::Truncated)?;
    let len = match length {
        0x00..=0x7F => usize::from(length),
        0x81..=0x84 => {
            let (bytes, tail) = rest
                .split_at_checked(usize::from(length & 0x07))
                .ok_or(TemplateError::Truncated)?;
            rest = tail;
            let len = bytes.iter().fold(0u32, |n, &b| (n << 8) | u32::from(b));
            usize::try_from(len).map_err(|_| TemplateError::BadLength)?
        }
        _ => return Err(TemplateError::BadLength),
    };
    let (value, rest) = rest.split_at_checked(len).ok_or(TemplateError::Truncated)?;
    Ok((tag, value, rest))
}

/// A byte that pads between data objects.
///
/// ISO/IEC 7816-4:2005 §5.2.2.1.
const fn is_padding(byte: u8) -> bool {
    byte == 0x00 || byte == 0xFF
}

/// The value of the template `tag`, the only data object of `data`; padding may surround it.
pub(crate) fn only(mut data: &[u8], tag: u32) -> Result<&[u8], TemplateError> {
    while let Some((&first, rest)) = data.split_first() {
        if !is_padding(first) {
            break;
        }
        data = rest;
    }
    let (found, value, rest) = next(data)?;
    if found != tag {
        return Err(TemplateError::WrongTemplate(found));
    }
    if !rest.iter().all(|&b| is_padding(b)) {
        return Err(TemplateError::TrailingData);
    }
    Ok(value)
}

/// Stores `value` in `slot` unless one is already there.
pub(crate) fn once<T>(slot: &mut Option<T>, tag: u32, value: T) -> Result<(), TemplateError> {
    match slot.replace(value) {
        None => Ok(()),
        Some(_) => Err(TemplateError::Duplicate(tag)),
    }
}

/// The encoded length of a data object with a value of `len` bytes.
pub(crate) const fn size(tag: u32, len: usize) -> Result<usize, BuildError> {
    if len > MAX_VALUE_LEN {
        return Err(BuildError::TooLong);
    }
    let tag_len = if tag > 0xFF { 2 } else { 1 };
    let length_len = match len {
        0..=0x7F => 1,
        0x80..=0xFF => 2,
        _ => 3,
    };
    Ok(tag_len + length_len + len)
}

/// Writes data objects into a buffer that [`Writer::template`] has found large enough.
pub(crate) struct Writer<'o> {
    out: &'o mut [u8],
    len: usize,
}

impl<'o> Writer<'o> {
    /// Starts the template `tag` whose value is `inner` bytes long, and returns the writer for that value
    /// with the length of the whole encoding.
    pub(crate) fn template(
        out: &'o mut [u8],
        tag: u32,
        inner: usize,
    ) -> Result<(Self, usize), BuildError> {
        let needed = size(tag, inner)?;
        if out.len() < needed {
            return Err(BuildError::BufferTooSmall { needed });
        }
        let mut writer = Self { out, len: 0 };
        writer.header(tag, inner);
        Ok((writer, needed))
    }

    fn put(&mut self, bytes: &[u8]) {
        self.out[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    /// The tag and length of a data object; `len` has passed [`size`].
    pub(crate) fn header(&mut self, tag: u32, len: usize) {
        // Every tag written is one of this crate's, of one or two bytes.
        let [.., tag_high, tag_low] = tag.to_be_bytes();
        if tag_high != 0 {
            self.put(&[tag_high]);
        }
        self.put(&[tag_low]);
        let [.., high, low] = len.to_be_bytes();
        match len {
            0..=0x7F => self.put(&[low]),
            0x80..=0xFF => self.put(&[0x81, low]),
            _ => self.put(&[0x82, high, low]),
        }
    }

    pub(crate) fn object(&mut self, tag: u32, value: &[u8]) {
        self.header(tag, value.len());
        self.put(value);
    }
}
