//! T=1 block framing: the block frame, the protocol control byte, the error detection code and the
//! protocol parameters of the Answer-to-Reset.
//!
//! This is the pure part of ISO/IEC 7816-3:2006 §11: bytes in, bytes out, no timing and no state.
//! The rules that decide *when* to send which block (chaining, waiting time extension, error
//! recovery) are a state machine and live in the `apdu-exchange` crate.
//!
//! Not built: the CRC. ISO/IEC 7816-3:2006 §11.3.4 only says "For its value, see ISO/IEC 13239", and
//! that standard is not in the local ISO collection, so no polynomial or initial value could be read.
//! [`Edc::Crc`] exists (the epilogue is two bytes and bit 1 of the first `TC` for T=1 selects it) but
//! every function that would have to compute it returns [`BlockError::CrcUnsupported`].

use core::fmt;

use crate::Atr;

/// The longest information field of a block: LEN `FE` is 254.
///
/// Source: ISO/IEC 7816-3:2006 §11.3.1 (information field of zero to 254 bytes), §11.3.2.3 (LEN `01` to `FE` encode
/// 1 to 254).
pub const MAX_INF_LEN: usize = 254;

/// Bytes of the prologue field: NAD, PCB and LEN.
///
/// Source: ISO/IEC 7816-3:2006 §11.3.1 (Figure 17).
pub const PROLOGUE_LEN: usize = 3;

/// The longest block with an LRC epilogue: prologue, 254 bytes of information and one epilogue byte.
///
/// Source: ISO/IEC 7816-3:2006 §11.4.2 note 2 ("The maximum block size is set to IFS plus four or five,
/// depending upon the size of the epilogue field"), with IFS at most 254.
pub const MAX_BLOCK_LEN_LRC: usize = PROLOGUE_LEN + MAX_INF_LEN + 1;

/// The initial and default value of IFSC and the initial value of IFSD.
///
/// Source: ISO/IEC 7816-3:2006 §11.4.2 ("The default value is 32" for IFSC; "The initial value of IFSD is 32").
pub const DEFAULT_IFS: u8 = 32;

/// The default `BWI` when the first `TB` for T=1 is absent.
///
/// Source: ISO/IEC 7816-3:2006 §11.4.3 ("The default value is BWI = 4").
pub const DEFAULT_BWI: u8 = 4;

/// The default `CWI` when the first `TB` for T=1 is absent.
///
/// Source: ISO/IEC 7816-3:2006 §11.4.3 ("The default value is CWI = 13").
pub const DEFAULT_CWI: u8 = 13;

/// The `NAD` value that no block may carry.
///
/// Source: ISO/IEC 7816-3:2006 §11.3.2.1 ("The value 'FF' is invalid. It is reserved for PPSS").
pub const NAD_INVALID: u8 = 0xFF;

/// The `NAD` byte for source address `sad` and destination address `dad`, each 0 to 7 (higher bits are
/// dropped). Bits 4 and 8 are written as zero.
///
/// Source: ISO/IEC 7816-3:2006 §11.3.2.1 ("Bits 1 to 3 are the source node address denoted SAD and bits 5 to 7 the
/// destination node address denoted DAD. Bits 4 and 8 are deprecated. The card should set them to 00").
#[must_use]
pub const fn nad(sad: u8, dad: u8) -> u8 {
    (sad & 0x07) | ((dad & 0x07) << 4)
}

/// The source node address (bits 1 to 3) of `nad`.
///
/// Source: ISO/IEC 7816-3:2006 §11.3.2.1.
#[must_use]
pub const fn sad(nad: u8) -> u8 {
    nad & 0x07
}

/// The destination node address (bits 5 to 7) of `nad`.
///
/// Source: ISO/IEC 7816-3:2006 §11.3.2.1.
#[must_use]
pub const fn dad(nad: u8) -> u8 {
    (nad >> 4) & 0x07
}

/// The error detection code of the epilogue field.
///
/// Source: ISO/IEC 7816-3:2006 §11.3.4 (LRC one byte, CRC two bytes), §11.4.4 (bit 1 of the first `TC` for T=1:
/// CRC if 1, LRC, the default, if 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Edc {
    /// One byte: exclusive-or of every byte of the block from NAD to LRC inclusive is `00`.
    #[default]
    Lrc,
    /// Two bytes, defined by ISO/IEC 13239, which this crate could not read: see the module documentation.
    Crc,
}

impl Edc {
    /// Bytes of the epilogue field.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.3.4.
    #[must_use]
    pub const fn len(self) -> usize {
        match self {
            Self::Lrc => 1,
            Self::Crc => 2,
        }
    }

    /// Never true: an epilogue field is mandatory. Present because `len` is.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }
}

/// The LRC of `bytes`: the exclusive-or of all of them.
///
/// For a block, pass NAD, PCB, LEN and INF; the result is the LRC byte to append. A whole received block
/// including its LRC gives `00` when it is intact.
///
/// Source: ISO/IEC 7816-3:2006 §11.3.4 ("exclusive-oring all the bytes of the block from NAD to LRC inclusive
/// shall give '00'. Any other value is invalid").
#[must_use]
pub fn lrc(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0, |acc, b| acc ^ b)
}

/// The four S-block functions.
///
/// Source: ISO/IEC 7816-3:2006 §11.3.2.2 (Figure 20 text: bits 6 to 1 `000000` RESYNCH, `000001` IFS,
/// `000010` ABORT, `000011` WTX; the response has bit 6 set).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SKind {
    /// Resynchronisation; INF absent. Only the interface device may request it (§11.6.3.2 rule 6).
    Resynch,
    /// Information field size; INF is one byte, the IFS.
    Ifs,
    /// Chain abortion; INF absent.
    Abort,
    /// Waiting time extension; INF is one byte, a multiplier of BWT.
    Wtx,
}

impl SKind {
    /// Whether INF is present, as one byte, for this function.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.3.3 ("INF shall be present with a single byte in an S-block adjusting IFS and
    /// WTX. INF shall be absent in an S-block managing chain abortion or resynchronization").
    #[must_use]
    pub const fn has_inf(self) -> bool {
        matches!(self, Self::Ifs | Self::Wtx)
    }

    const fn code(self) -> u8 {
        match self {
            Self::Resynch => 0b00_0000,
            Self::Ifs => 0b00_0001,
            Self::Abort => 0b00_0010,
            Self::Wtx => 0b00_0011,
        }
    }
}

/// What the low four bits of an R-block's PCB say.
///
/// The standard says bits 4 to 1 "may be ignored" and that N(R) alone states whether the block reports an
/// error, so a receiver should not act on this field.
///
/// Source: ISO/IEC 7816-3:2006 §11.3.2.2 (`0-N(R)-0000` error-free acknowledgement, `0-N(R)-0001` redundancy code
/// error or character parity error, `0-N(R)-0010` other errors, any other value reserved).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RCode {
    /// `0000`.
    Ack,
    /// `0001`: a redundancy code error or a character parity error was detected.
    EdcOrParity,
    /// `0010`: some other error.
    Other,
    /// Any other nibble: reserved for future use.
    Reserved(u8),
}

impl RCode {
    const fn from_nibble(n: u8) -> Self {
        match n {
            0 => Self::Ack,
            1 => Self::EdcOrParity,
            2 => Self::Other,
            n => Self::Reserved(n),
        }
    }

    const fn nibble(self) -> u8 {
        match self {
            Self::Ack => 0,
            Self::EdcOrParity => 1,
            Self::Other => 2,
            Self::Reserved(n) => n & 0x0F,
        }
    }
}

/// The protocol control byte, classified.
///
/// The sequence numbers are one bit each, so they are `bool` (`false` is 0, `true` is 1).
///
/// Source: ISO/IEC 7816-3:2006 §11.3.2.2 (Figures 18, 19 and 20 and the text around them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pcb {
    /// Information block: bit 8 is 0, bit 7 is N(S), bit 6 is the more-data bit, bits 5 to 1 are zero.
    I {
        /// The send-sequence number N(S).
        ns: bool,
        /// The more-data bit: the block is chained to a following I-block.
        more: bool,
    },
    /// Receive-ready block: bits 8 and 7 are `10`, bit 6 is 0, bit 5 is N(R), bits 4 to 1 the [`RCode`].
    R {
        /// N(R): the send-sequence number of the I-block the sender expects next.
        nr: bool,
        /// The low nibble, which a receiver may ignore.
        code: RCode,
    },
    /// Supervisory block: bits 8 and 7 are `11`, bit 6 is the response bit, bits 5 to 1 the function.
    S {
        /// The function.
        kind: SKind,
        /// True for a response, false for a request (bit 6).
        response: bool,
    },
}

impl Pcb {
    /// Classifies a PCB byte. `None` is an invalid PCB ("unknown encoding", §11.6.3.1): an I-block with a
    /// reserved bit set, an R-block with bit 6 set, and every S-block value not listed, including the
    /// deprecated `E4`.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.3.2.2 ("Bits 5 to 1 are reserved for future use and shall be set to 0" for I;
    /// "Any other value is reserved for future use" for R and S; "100100 is deprecated"); §11.6.3.1 (an invalid
    /// PCB is an invalid block).
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        if byte & 0x80 == 0 {
            if byte & 0x1F != 0 {
                return None;
            }
            return Some(Self::I {
                ns: byte & 0x40 != 0,
                more: byte & 0x20 != 0,
            });
        }
        if byte & 0x40 == 0 {
            if byte & 0x20 != 0 {
                return None;
            }
            return Some(Self::R {
                nr: byte & 0x10 != 0,
                code: RCode::from_nibble(byte & 0x0F),
            });
        }
        let response = byte & 0x20 != 0;
        let kind = match byte & 0x1F {
            0b0_0000 => SKind::Resynch,
            0b0_0001 => SKind::Ifs,
            0b0_0010 => SKind::Abort,
            0b0_0011 => SKind::Wtx,
            _ => return None,
        };
        Some(Self::S { kind, response })
    }

    /// The PCB byte.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.3.2.2.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::I { ns, more } => ((ns as u8) << 6) | ((more as u8) << 5),
            Self::R { nr, code } => 0x80 | ((nr as u8) << 4) | code.nibble(),
            Self::S { kind, response } => 0xC0 | ((response as u8) << 5) | kind.code(),
        }
    }
}

/// Why a block could not be parsed or built.
///
/// Source of the conditions: ISO/IEC 7816-3:2006 §11.3 and §11.6.3.1 (the list of invalid blocks).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockError {
    /// Fewer bytes than the prologue and the epilogue.
    TooShort {
        /// Bytes supplied.
        len: usize,
    },
    /// LEN is `FF`, reserved for future use (§11.3.2.3).
    ReservedLen,
    /// The block is not `3 + LEN + epilogue` bytes: loss of synchronisation (§11.6.3.1).
    BadLength {
        /// The information bytes LEN announces.
        declared: usize,
        /// The information bytes the byte string has room for.
        available: usize,
    },
    /// The LRC does not make the exclusive-or of the block `00` (§11.3.4).
    BadEdc {
        /// The LRC that the other bytes need.
        expected: u8,
        /// The last byte of the block.
        found: u8,
    },
    /// NAD is `FF` (§11.3.2.1).
    InvalidNad,
    /// The PCB is an unknown encoding (§11.3.2.2).
    InvalidPcb(u8),
    /// INF is present or absent against the block type, or an S-block's single byte is not a single byte
    /// (§11.3.3).
    BadInf,
    /// An information field longer than 254 bytes cannot be built.
    InfTooLong {
        /// Bytes supplied.
        len: usize,
    },
    /// The output buffer is too small; nothing is written.
    BufferTooSmall {
        /// Bytes the block needs.
        needed: usize,
        /// Bytes the buffer has.
        available: usize,
    },
    /// The CRC was asked for and this crate has no CRC (see the module documentation).
    CrcUnsupported,
}

impl fmt::Display for BlockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TooShort { len } => write!(f, "{len} bytes is shorter than a block"),
            Self::ReservedLen => f.write_str("LEN FF is reserved"),
            Self::BadLength {
                declared,
                available,
            } => write!(
                f,
                "LEN says {declared} information bytes, block has {available}"
            ),
            Self::BadEdc { expected, found } => {
                write!(f, "LRC is {found:02X}, the block needs {expected:02X}")
            }
            Self::InvalidNad => f.write_str("NAD FF is invalid"),
            Self::InvalidPcb(b) => write!(f, "PCB {b:02X} is not a valid encoding"),
            Self::BadInf => f.write_str("information field does not fit the block type"),
            Self::InfTooLong { len } => write!(f, "information field of {len} bytes exceeds 254"),
            Self::BufferTooSmall { needed, available } => {
                write!(f, "buffer of {available} bytes cannot hold {needed}")
            }
            Self::CrcUnsupported => f.write_str("CRC is not implemented (ISO/IEC 13239 not read)"),
        }
    }
}

impl core::error::Error for BlockError {}

/// One block: NAD, PCB and an information field; LEN and the epilogue are derived.
///
/// Source: ISO/IEC 7816-3:2006 §11.3.1 (Figure 17).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block<'a> {
    /// The node address byte.
    pub nad: u8,
    /// The classified protocol control byte.
    pub pcb: Pcb,
    /// The information field.
    pub inf: &'a [u8],
}

impl<'a> Block<'a> {
    /// Parses one whole block, checking in this order: length, LEN `FF`, LEN against the byte count, the
    /// LRC, NAD, PCB, and the information field against the block type.
    ///
    /// The LRC is checked before the PCB so that a corrupted byte shows as an error-detection failure
    /// rather than as an unknown encoding.
    ///
    /// # Errors
    ///
    /// A [`BlockError`] naming the first rule broken; [`BlockError::CrcUnsupported`] for [`Edc::Crc`].
    pub fn parse(bytes: &'a [u8], edc: Edc) -> Result<Self, BlockError> {
        if edc == Edc::Crc {
            return Err(BlockError::CrcUnsupported);
        }
        let epilogue = edc.len();
        if bytes.len() < PROLOGUE_LEN + epilogue {
            return Err(BlockError::TooShort { len: bytes.len() });
        }
        let len = bytes[2];
        if len == 0xFF {
            return Err(BlockError::ReservedLen);
        }
        let declared = usize::from(len);
        let available = bytes.len() - PROLOGUE_LEN - epilogue;
        if declared != available {
            return Err(BlockError::BadLength {
                declared,
                available,
            });
        }
        let (body, last) = bytes.split_at(bytes.len() - 1);
        if lrc(body) != last[0] {
            return Err(BlockError::BadEdc {
                expected: lrc(body),
                found: last[0],
            });
        }
        if bytes[0] == NAD_INVALID {
            return Err(BlockError::InvalidNad);
        }
        let pcb = Pcb::from_byte(bytes[1]).ok_or(BlockError::InvalidPcb(bytes[1]))?;
        let inf = &bytes[PROLOGUE_LEN..PROLOGUE_LEN + declared];
        check_inf(pcb, inf)?;
        Ok(Self {
            nad: bytes[0],
            pcb,
            inf,
        })
    }

    /// Bytes the block occupies with the epilogue `edc`.
    #[must_use]
    pub const fn encoded_len(&self, edc: Edc) -> usize {
        PROLOGUE_LEN + self.inf.len() + edc.len()
    }

    /// Writes the block into `out` and returns the number of bytes written. Nothing is written on error.
    ///
    /// # Errors
    ///
    /// [`BlockError::CrcUnsupported`], [`BlockError::InvalidNad`], [`BlockError::InfTooLong`],
    /// [`BlockError::BadInf`] (the information field does not fit the PCB) or
    /// [`BlockError::BufferTooSmall`].
    pub fn encode_into(&self, edc: Edc, out: &mut [u8]) -> Result<usize, BlockError> {
        if edc == Edc::Crc {
            return Err(BlockError::CrcUnsupported);
        }
        if self.nad == NAD_INVALID {
            return Err(BlockError::InvalidNad);
        }
        if self.inf.len() > MAX_INF_LEN {
            return Err(BlockError::InfTooLong {
                len: self.inf.len(),
            });
        }
        check_inf(self.pcb, self.inf)?;
        let needed = self.encoded_len(edc);
        if out.len() < needed {
            return Err(BlockError::BufferTooSmall {
                needed,
                available: out.len(),
            });
        }
        out[0] = self.nad;
        out[1] = self.pcb.to_byte();
        // The length was checked against MAX_INF_LEN above.
        out[2] = u8::try_from(self.inf.len()).unwrap_or(0xFE);
        out[PROLOGUE_LEN..PROLOGUE_LEN + self.inf.len()].copy_from_slice(self.inf);
        out[needed - 1] = lrc(&out[..needed - 1]);
        Ok(needed)
    }
}

/// INF against the block type.
///
/// Source: ISO/IEC 7816-3:2006 §11.3.3 (absent in an R-block; one byte in S IFS and WTX, either direction;
/// absent in S ABORT and RESYNCH), §11.3.1 (an R-block's information field "shall be absent").
fn check_inf(pcb: Pcb, inf: &[u8]) -> Result<(), BlockError> {
    let ok = match pcb {
        Pcb::I { .. } => true,
        Pcb::R { .. } => inf.is_empty(),
        Pcb::S { kind, .. } => inf.len() == usize::from(kind.has_inf()),
    };
    if ok { Ok(()) } else { Err(BlockError::BadInf) }
}

/// Why the T=1 parameters of an Answer-to-Reset cannot be used.
///
/// Source of the conditions: ISO/IEC 7816-3:2006 §11.4.2 to §11.4.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamsError {
    /// The first `TA` for T=1 is `00` or `FF`, reserved (§11.4.2).
    ReservedIfsc(u8),
    /// BWI, bits 8 to 5 of the first `TB` for T=1, is `A` to `F`, reserved (§11.4.3).
    ReservedBwi(u8),
    /// A reserved bit (8 to 2) of the first `TC` for T=1 is set (§11.4.4).
    ReservedTcBits(u8),
}

impl fmt::Display for ParamsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ReservedIfsc(v) => write!(f, "IFSC {v:02X} is reserved"),
            Self::ReservedBwi(v) => write!(f, "BWI {v:X} is reserved"),
            Self::ReservedTcBits(v) => write!(f, "TC {v:02X} sets reserved bits"),
        }
    }
}

impl core::error::Error for ParamsError {}

/// The T=1 protocol parameters an Answer-to-Reset sets, or their defaults.
///
/// Source: ISO/IEC 7816-3:2006 §11.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// IFSC: the largest information field the card receives, 1 to 254.
    pub ifsc: u8,
    /// BWI, 0 to 9.
    pub bwi: u8,
    /// CWI, 0 to 15.
    pub cwi: u8,
    /// The error detection code.
    pub edc: Edc,
}

impl Params {
    /// The values in force when the Answer-to-Reset has no `TA3`/`TB3`/`TC3` for T=1: IFSC 32, BWI 4, CWI 13, LRC.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.4.2 (IFSC default 32), §11.4.3 (BWI 4, CWI 13), §11.4.4 (LRC default).
    pub const DEFAULT: Self = Self {
        ifsc: DEFAULT_IFS,
        bwi: DEFAULT_BWI,
        cwi: DEFAULT_CWI,
        edc: Edc::Lrc,
    };

    /// Reads the T=1 parameters from the first `TA`, `TB` and `TC` for T=1 (`TA3 TB3 TC3` in the Answer-to-Reset):
    /// IFSC is the whole `TA` byte (`01` to `FE`), CWI is bits 4 to 1 of `TB` and BWI bits 8 to 5, and bit 1 of
    /// `TC` selects CRC. An absent byte takes its default.
    ///
    /// `Ok(None)` means T=1 is not among the protocols the card offers.
    ///
    /// # Errors
    ///
    /// [`ParamsError`] for a reserved value; the standard says reserved values are for future use, so this
    /// does not guess a meaning for them.
    pub fn from_atr(atr: &Atr<'_>) -> Result<Option<Self>, ParamsError> {
        if !atr.protocols().contains(1) {
            return Ok(None);
        }
        let group = atr.protocol_bytes(1, 0).unwrap_or_default();
        Self::from_bytes(group.ta, group.tb, group.tc).map(Some)
    }

    /// The same from the three bytes themselves; `None` is an absent byte.
    ///
    /// # Errors
    ///
    /// [`ParamsError`] for a reserved value.
    pub fn from_bytes(ta: Option<u8>, tb: Option<u8>, tc: Option<u8>) -> Result<Self, ParamsError> {
        let ifsc = match ta {
            None => DEFAULT_IFS,
            Some(0x00 | 0xFF) => return Err(ParamsError::ReservedIfsc(ta.unwrap_or(0))),
            Some(v) => v,
        };
        let (bwi, cwi) = match tb {
            None => (DEFAULT_BWI, DEFAULT_CWI),
            Some(v) if v >> 4 > 9 => return Err(ParamsError::ReservedBwi(v >> 4)),
            Some(v) => (v >> 4, v & 0x0F),
        };
        let edc = match tc {
            Some(v) if v & 0xFE != 0 => return Err(ParamsError::ReservedTcBits(v)),
            Some(v) if v & 1 == 1 => Edc::Crc,
            None | Some(_) => Edc::Lrc,
        };
        Ok(Self {
            ifsc,
            bwi,
            cwi,
            edc,
        })
    }

    /// The character waiting time in etu: `11 + 2^CWI`.
    ///
    /// Source: ISO/IEC 7816-3:2006 §11.4.3 ("CWT = (11 + 2^CWI) etu"; the extracted text shows the exponent flat and
    /// the standard's own check, "the minimum value is CWT = 12 etu", only holds for the exponent: `11 + 2^0`).
    #[must_use]
    pub const fn cwt_etu(&self) -> u32 {
        11 + (1u32 << self.cwi)
    }
}
