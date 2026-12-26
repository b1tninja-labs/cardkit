//! The ENVELOPE command: carrying a command APDU, or a BER-TLV data object, in the data fields of
//! several commands.

use crate::{Command, Error, try_set_chaining};

/// INS of ENVELOPE carrying [part of] a command APDU, `C2`.
///
/// Source: ISO/IEC 7816-4:2005 §7.6.2, Table 82 (INS `C2` is "[part of] a command APDU"). Table 4
/// lists the same pair as `C2`, `C3` (its extracted text interleaves, so only Table 82 was used).
pub const ENVELOPE_INS_APDU: u8 = 0xC2;

/// INS of ENVELOPE carrying [part of] a BER-TLV data object, `C3`.
///
/// Source: ISO/IEC 7816-4:2005 §7.6.2, Table 82 (INS `C3` is "[part of] a BER-TLV data object").
pub const ENVELOPE_INS_BER_TLV: u8 = 0xC3;

/// Largest segment [`EnvelopeSplitter`] puts in one ENVELOPE command: a short Lc holds 255 bytes.
///
/// Source: ISO/IEC 7816-3:2006 §12.2.7 (case 3E.2: the command APDU "shall be split into
/// consecutive segments of less than 256 bytes transmitted into the data bytes of consecutive
/// ENVELOPE command TPDUs").
pub const MAX_SEGMENT_LEN: usize = 255;

/// What an ENVELOPE command carries.
///
/// Source: ISO/IEC 7816-4:2005 §7.6.2, Table 82.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeKind {
    /// INS `C2`: part of a command APDU; the response data field is part of a response APDU.
    CommandApdu,
    /// INS `C3`: part of a BER-TLV data object; the response data field is absent.
    BerTlv,
}

impl EnvelopeKind {
    /// The INS byte.
    #[must_use]
    pub const fn ins(self) -> u8 {
        match self {
            Self::CommandApdu => ENVELOPE_INS_APDU,
            Self::BerTlv => ENVELOPE_INS_BER_TLV,
        }
    }
}

/// Builds one ENVELOPE command `CLA C2|C3 00 00 [Lc data]`, with no Le.
///
/// `cla` is the caller's: Table 82 gives it as "as defined in 5.1.1" and this crate adds no
/// chaining bit. P1-P2 is `0000` ("any other value is reserved for future use"). `data` may be
/// empty, in which case there is no Lc ("present for encoding Nc > 0"); the length limit of the
/// form is checked when the command is encoded. Add `.with_le(..)` when a response data field
/// is wanted ("present for encoding Ne > 0").
///
/// Source: ISO/IEC 7816-4:2005 §7.6.2, Table 82 (read through the `primarysource` ISO
/// collection; the table's labels and values are interleaved in the extracted text, and each
/// value was matched to its field by its content: `0000` can only be P1-P2, "present for encoding
/// Nc > 0" only Lc).
#[must_use]
pub const fn envelope(cla: u8, kind: EnvelopeKind, data: &[u8]) -> Command<'_> {
    Command::new(cla, kind.ins(), 0x00, 0x00).with_data(data)
}

/// Splits a byte string, normally an encoded command APDU, into ENVELOPE commands.
///
/// Every command carries `segment_len` bytes except the last, which carries the rest (1 to
/// `segment_len`). An empty input yields one command with no data. The commands are in order; the
/// Le of each is absent.
///
/// The CLA is the caller's on every command of [`EnvelopeKind::CommandApdu`] (INS `C2`, even, so
/// nothing is asked of a data field by itself). A [`EnvelopeKind::BerTlv`] string (INS `C3`, odd)
/// that needs more than one command is sent under command chaining: an unchained command of an odd
/// INS has a BER-TLV data field (ISO/IEC 7816-4:2005 §5.1.2), which a piece of an object is not, and
/// only chaining may split data objects, the data fields together being BER-TLV. Every command but
/// the last then has bit 5 of CLA set (§5.1.1.1) and the last has the caller's CLA as given, so a
/// caller whose string is itself part of a longer chain sets the bit. The constructors refuse such
/// a string under a class byte outside the interindustry class. Whether the card supports command
/// chaining is for the caller to check (§5.1.1.1: it says so in its historical bytes or EF.ATR),
/// and so is each response before the last (`9000`).
///
/// Source: ISO/IEC 7816-3:2006 §12.2.7 (case 3E.2) and §12.2.8 (case 4E.2): a command APDU with
/// Nc above 255 is split into segments of less than 256 bytes sent in the data fields of
/// consecutive ENVELOPE commands; the response to the last one is the response to the APDU; a
/// `6D00` to the first means the card does not support ENVELOPE. §12.2.7 adds "the absence of
/// data bytes means end of data string", a sentence this crate cannot tie to a byte-level rule,
/// so no terminating empty command is produced (see the roadmap). What is segmented, the whole
/// APDU or the APDU without its Le field, is not settled by the text read: the caller decides
/// what to pass.
#[derive(Clone, Debug)]
pub struct EnvelopeSplitter<'a> {
    cla: u8,
    kind: EnvelopeKind,
    rest: &'a [u8],
    segment_len: usize,
    finished: bool,
}

impl<'a> EnvelopeSplitter<'a> {
    /// A splitter with segments of [`MAX_SEGMENT_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`Error::ChainingClass`] for a BER-TLV string above 255 bytes under a non-interindustry CLA.
    pub const fn new(cla: u8, kind: EnvelopeKind, bytes: &'a [u8]) -> Result<Self, Error> {
        Self::with_segment_len(cla, kind, bytes, MAX_SEGMENT_LEN)
    }

    /// A splitter with segments of `segment_len` bytes, 1..=[`MAX_SEGMENT_LEN`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidChunkLen`] for 0 or more than 255; [`Error::ChainingClass`] for a BER-TLV string
    /// longer than `segment_len` under a non-interindustry CLA.
    pub const fn with_segment_len(
        cla: u8,
        kind: EnvelopeKind,
        bytes: &'a [u8],
        segment_len: usize,
    ) -> Result<Self, Error> {
        if segment_len == 0 || segment_len > MAX_SEGMENT_LEN {
            return Err(Error::InvalidChunkLen { len: segment_len });
        }
        if matches!(kind, EnvelopeKind::BerTlv)
            && bytes.len() > segment_len
            && try_set_chaining(cla).is_none()
        {
            return Err(Error::ChainingClass { cla });
        }
        Ok(Self {
            cla,
            kind,
            rest: bytes,
            segment_len,
            finished: false,
        })
    }
}

impl<'a> Iterator for EnvelopeSplitter<'a> {
    type Item = Command<'a>;

    fn next(&mut self) -> Option<Command<'a>> {
        if self.finished {
            return None;
        }
        let take = self.rest.len().min(self.segment_len);
        let (segment, rest) = self.rest.split_at(take);
        self.rest = rest;
        self.finished = rest.is_empty();
        let cla = match self.kind {
            EnvelopeKind::BerTlv if !self.finished => {
                // The constructor refused every class without a chaining bit.
                try_set_chaining(self.cla).unwrap_or(self.cla)
            }
            _ => self.cla,
        };
        Some(envelope(cla, self.kind, segment))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = if self.finished {
            0
        } else {
            self.rest.len().div_ceil(self.segment_len).max(1)
        };
        (n, Some(n))
    }
}

impl ExactSizeIterator for EnvelopeSplitter<'_> {}
