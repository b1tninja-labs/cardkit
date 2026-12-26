//! The little BER-TLV reading and writing that the three templates of this crate need. Private: this is
//! not a TLV codec for callers.
//!
//! Crate policy where SP 800-73-5 is silent: a tag is one or two bytes; a length is the short form or
//! `81` to `84` followed by that many bytes, minimal or not; the padding bytes `00` and `FF` are not
//! accepted where a tag is expected. Builders write one or two tag bytes and the shortest length form,
//! with values of at most 65535 bytes.

/// The longest value a builder writes.
const MAX_VALUE_LEN: usize = 0xFFFF;

/// Why a template was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum TemplateError {
    /// The data ends inside a tag, a length or a value.
    Truncated,
    /// A padding byte, or a tag of more than two bytes, where a tag is expected.
    BadTag,
    /// A length field that is indefinite, reserved or does not fit in `usize`.
    BadLength,
    /// The data starts with a tag other than the template's.
    WrongTemplate(u16),
    /// Bytes follow the template.
    TrailingData,
    /// A data object the template's table does not list.
    UnknownTag(u16),
    /// A data object that may appear once appears again.
    Duplicate(u16),
    /// A mandatory data object is absent.
    Missing(u16),
    /// A data object's value has a length or content the standard does not allow.
    BadValue(u16),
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
}

/// The first data object of `data`: its tag, its value and what follows.
pub(crate) fn next(data: &[u8]) -> Result<(u16, &[u8], &[u8]), TemplateError> {
    let (&first, mut rest) = data.split_first().ok_or(TemplateError::Truncated)?;
    if first == 0x00 || first == 0xFF {
        return Err(TemplateError::BadTag);
    }
    let mut tag = u16::from(first);
    if first & 0x1F == 0x1F {
        let (&second, tail) = rest.split_first().ok_or(TemplateError::Truncated)?;
        if second & 0x80 != 0 {
            return Err(TemplateError::BadTag);
        }
        tag = (tag << 8) | u16::from(second);
        rest = tail;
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

/// The value of the template `tag`, which must be all of `data`.
pub(crate) fn only(data: &[u8], tag: u16) -> Result<&[u8], TemplateError> {
    let (found, value, rest) = next(data)?;
    if found != tag {
        return Err(TemplateError::WrongTemplate(found));
    }
    if !rest.is_empty() {
        return Err(TemplateError::TrailingData);
    }
    Ok(value)
}

/// Stores `value` in `slot` unless one is already there.
pub(crate) fn once<T>(slot: &mut Option<T>, tag: u16, value: T) -> Result<(), TemplateError> {
    match slot.replace(value) {
        None => Ok(()),
        Some(_) => Err(TemplateError::Duplicate(tag)),
    }
}

/// The encoded length of a data object with a value of `len` bytes.
pub(crate) const fn size(tag: u16, len: usize) -> Result<usize, BuildError> {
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
        tag: u16,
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
    pub(crate) fn header(&mut self, tag: u16, len: usize) {
        let [tag_high, tag_low] = tag.to_be_bytes();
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

    pub(crate) fn object(&mut self, tag: u16, value: &[u8]) {
        self.header(tag, value.len());
        self.put(value);
    }
}
