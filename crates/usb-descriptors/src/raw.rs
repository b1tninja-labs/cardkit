//! The raw layer: walk a byte blob descriptor by descriptor, stepping by `bLength`.

use crate::{DescriptorType, Error, Kind, TotalLengthProblem};

/// One framed descriptor. USB 2.0 §9.5: byte 0 is `bLength`, byte 1 is `bDescriptorType`.
///
/// [`RawDescriptors`] guarantees `bytes.len() == bLength` and `bLength >= 2`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RawDescriptor<'a> {
    /// Offset of the first byte from the start of the slice that was walked.
    pub offset: usize,
    /// The `bDescriptorType` byte with bit 7 cleared: the bit is reserved and "the host ignores
    /// the setting of this bit", USB Common Class Specification 1.0 §3.11. `bytes[1]` keeps the
    /// byte as received.
    pub descriptor_type: DescriptorType,
    /// The whole descriptor, header included.
    pub bytes: &'a [u8],
}

impl<'a> RawDescriptor<'a> {
    /// The `bLength` byte. USB 2.0 §9.5.
    #[must_use]
    pub fn b_length(&self) -> u8 {
        self.bytes.first().copied().unwrap_or(0)
    }

    /// The bytes after the two-byte header.
    #[must_use]
    pub fn payload(&self) -> &'a [u8] {
        self.bytes.get(2..).unwrap_or(&[])
    }
}

/// Iterator over the descriptors in a blob, advancing by each `bLength`. USB 2.0 §9.5.
///
/// Total: it yields at most one `Err` and then `None`, never panics and never reads past the
/// slice. A `bLength` above the size a descriptor defines is not an error here.
#[derive(Clone, Debug)]
pub struct RawDescriptors<'a> {
    rest: &'a [u8],
    offset: usize,
    /// `wTotalLength` when walking inside a configuration.
    limit: Option<u16>,
    done: bool,
}

impl<'a> RawDescriptors<'a> {
    /// Starts at the first byte of `bytes`.
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Self {
        Self {
            rest: bytes,
            offset: 0,
            limit: None,
            done: false,
        }
    }

    /// Walks `bytes`, which end where a configuration's `wTotalLength` ends, so a straddling
    /// descriptor is reported as `BadTotalLength` and not as truncation.
    pub(crate) fn bounded(bytes: &'a [u8], offset: usize, w_total_length: u16) -> Self {
        Self {
            rest: bytes,
            offset,
            limit: Some(w_total_length),
            done: false,
        }
    }

    pub(crate) fn rest_len(&self) -> usize {
        self.rest.len()
    }

    pub(crate) fn offset(&self) -> usize {
        self.offset
    }

    /// Removes the first `n` bytes, which the caller has already framed, and returns them.
    pub(crate) fn take_bytes(&mut self, n: usize) -> &'a [u8] {
        let (head, tail) = self.rest.split_at(n.min(self.rest.len()));
        self.rest = tail;
        self.offset += head.len();
        head
    }

    fn short(&mut self, needed: usize) -> Error {
        let offset = self.offset;
        let err = match self.limit {
            Some(w_total_length) => Error::BadTotalLength {
                w_total_length,
                reason: TotalLengthProblem::EndsInsideDescriptor { offset },
            },
            None => Error::Truncated {
                offset,
                needed,
                available: self.rest.len(),
            },
        };
        self.done = true;
        err
    }
}

impl<'a> Iterator for RawDescriptors<'a> {
    type Item = Result<RawDescriptor<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.rest.is_empty() {
            return None;
        }
        if self.rest.len() < 2 {
            return Some(Err(self.short(2)));
        }
        let b_length = self.rest[0];
        if b_length < 2 {
            // A zero would never advance; a one has no type byte. Crate rule (design §0).
            self.done = true;
            return Some(Err(Error::BadLength {
                offset: self.offset,
                kind: Kind::Header,
                b_length,
                min: 2,
            }));
        }
        let len = usize::from(b_length);
        if self.rest.len() < len {
            return Some(Err(self.short(len)));
        }
        let (bytes, rest) = self.rest.split_at(len);
        let item = RawDescriptor {
            offset: self.offset,
            descriptor_type: DescriptorType::from_received(bytes[1]),
            bytes,
        };
        self.rest = rest;
        self.offset += len;
        Some(Ok(item))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_by_b_length_even_when_it_exceeds_the_defined_size() {
        // constructed: a 4-byte unknown descriptor followed by a 3-byte one.
        let b = [4, 0x30, 1, 2, 3, 0x31, 9];
        let got: [usize; 2] = {
            let mut it = RawDescriptors::new(&b);
            [
                it.next().unwrap().unwrap().offset,
                it.next().unwrap().unwrap().offset,
            ]
        };
        assert_eq!(got, [0, 4]);
    }

    #[test]
    fn payload_is_everything_after_the_header() {
        let b = [4, 0x30, 7, 8];
        let d = RawDescriptors::new(&b).next().unwrap().unwrap();
        assert_eq!(d.b_length(), 4);
        assert_eq!(d.descriptor_type, DescriptorType(0x30));
        assert_eq!(d.payload(), [7, 8]);
    }

    #[test]
    fn one_error_then_the_iterator_stays_finished() {
        let b = [0, 1, 2, 3];
        let mut it = RawDescriptors::new(&b);
        assert!(matches!(
            it.next(),
            Some(Err(Error::BadLength { b_length: 0, .. }))
        ));
        assert!(it.next().is_none());
        assert!(it.next().is_none());
    }

    #[test]
    fn a_lone_trailing_byte_is_truncation() {
        let b = [3, 0x30, 0, 9];
        let mut it = RawDescriptors::new(&b);
        assert!(it.next().unwrap().is_ok());
        assert_eq!(
            it.next(),
            Some(Err(Error::Truncated {
                offset: 3,
                needed: 2,
                available: 1
            }))
        );
    }
}
