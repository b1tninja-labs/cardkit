//! Protocol and parameters selection: the PPS request and response frame and the rule for a successful exchange.
//!
//! Source: ISO/IEC 7816-3:2006 §9 (§9.2 the frame, §9.3 the exchange). Bytes in, bytes out, no I/O: the
//! interface device sends the request and the card may answer, and what to do on a time-out or a refusal
//! (§9.1: deactivate) is the caller's.
//!
//! The frame does not know the card, so [`Pps::fi_di`] decodes `PPS1` and applies no range. The check that it
//! lies "from Fd to Fi and from Dd to Di" (§9.2), a range of values and not of codes, is made against an
//! Answer-to-Reset by `apdu-exchange` (`PpsExchange::for_atr`).

use core::fmt;

use crate::atr::{FiDi, FiDiError};

/// `PPSS`, the initial byte of a PPS request and of a PPS response.
///
/// Source: ISO/IEC 7816-3:2006 §9.2 ("set to 'FF'"); §6.3.1 note 1 makes it invalid as `CLA` (T=0) and `NAD` (T=1).
pub const PPSS: u8 = 0xFF;

/// The longest PPS frame: `PPSS`, `PPS0`, `PPS1`, `PPS2`, `PPS3` and `PCK`.
///
/// Source: ISO/IEC 7816-3:2006 §9.2 (Figure 16).
pub const MAX_PPS_LEN: usize = 6;

const PPS1_BIT: u8 = 0x10;
const PPS2_BIT: u8 = 0x20;
const PPS3_BIT: u8 = 0x40;
const PPS0_RESERVED_BIT: u8 = 0x80;

/// Why a byte string is not a PPS frame, or a frame was not built.
///
/// Source: ISO/IEC 7816-3:2006 §9.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PpsError {
    /// Fewer than the three bytes `PPSS`, `PPS0` and `PCK`.
    TooShort,
    /// The first byte is not [`PPSS`].
    BadPpss {
        /// The byte supplied.
        ppss: u8,
    },
    /// Bit 8 of `PPS0` is 1; it is reserved and "shall be set to 0".
    ReservedBit,
    /// The frame is shorter than `PPS0` announces.
    Truncated,
    /// The frame is longer than `PPS0` announces.
    TrailingBytes,
    /// The exclusive-or of `PPSS` to `PCK` is not `00`.
    BadCheck,
    /// The type `T` of a request is above 15 (it is four bits).
    InvalidType {
        /// The value supplied.
        t: u8,
    },
}

impl fmt::Display for PpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TooShort => f.write_str("PPS frame shorter than PPSS, PPS0 and PCK"),
            Self::BadPpss { ppss } => write!(f, "PPSS {ppss:#04x} is not ff"),
            Self::ReservedBit => f.write_str("bit 8 of PPS0 is set"),
            Self::Truncated => f.write_str("PPS frame ends inside the bytes PPS0 announces"),
            Self::TrailingBytes => f.write_str("PPS frame has bytes PPS0 does not announce"),
            Self::BadCheck => f.write_str("exclusive-or of PPSS to PCK is not 00"),
            Self::InvalidType { t } => write!(f, "protocol type {t} does not fit four bits"),
        }
    }
}

impl core::error::Error for PpsError {}

/// Why a PPS response does not make the exchange successful.
///
/// Source: ISO/IEC 7816-3:2006 §9.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExchangeError {
    /// Bits 4 to 1 of `PPS0` differ between request and response.
    TypeDiffers,
    /// The response carries `PPS1`, `PPS2` or `PPS3` (`which` is 1, 2 or 3) that the request did not.
    ByteAdded {
        /// Which optional byte.
        which: u8,
    },
    /// The response carries the optional byte `which` with a value other than the request's.
    ByteChanged {
        /// Which optional byte.
        which: u8,
    },
    /// The `PPS1` the card echoed does not decode.
    Pps1(FiDiError),
}

impl fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TypeDiffers => f.write_str("PPS response proposes another protocol type"),
            Self::ByteAdded { which } => {
                write!(f, "PPS{which} in the response is not in the request")
            }
            Self::ByteChanged { which } => {
                write!(f, "PPS{which} in the response differs from the request")
            }
            Self::Pps1(e) => write!(f, "PPS1 in the response: {e}"),
        }
    }
}

impl core::error::Error for ExchangeError {}

/// What a successful exchange fixed.
///
/// Source: ISO/IEC 7816-3:2006 §9.2 (`PPS1`, `PPS2`), §9.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Negotiated {
    /// The protocol type `T` selected.
    pub protocol: u8,
    /// `Fn` and `Dn`: the echoed `PPS1`, or `Fd` and `Dd` (372 and 1) when the response carries none.
    pub fi_di: FiDi,
    /// `PPS2` when the response carries it (raw: it is encoded as the first `TB` for T=15, which this crate does
    /// not decode); `None` means the card does not use SPU.
    pub pps2: Option<u8>,
    /// `PPS3`, reserved for future use, when the response carries it.
    pub pps3: Option<u8>,
}

/// A PPS request or response.
///
/// Source: ISO/IEC 7816-3:2006 §9.2 (Figure 16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pps {
    t: u8,
    pps1: Option<u8>,
    pps2: Option<u8>,
    pps3: Option<u8>,
}

impl Pps {
    /// A frame proposing protocol type `t`, with optional `PPS1`, `PPS2` and `PPS3` (raw bytes).
    ///
    /// # Errors
    ///
    /// [`PpsError::InvalidType`] when `t` is above 15.
    pub const fn new(
        t: u8,
        pps1: Option<u8>,
        pps2: Option<u8>,
        pps3: Option<u8>,
    ) -> Result<Self, PpsError> {
        if t > 15 {
            return Err(PpsError::InvalidType { t });
        }
        Ok(Self {
            t,
            pps1,
            pps2,
            pps3,
        })
    }

    /// A request for type `t`, proposing `fi_di` as `PPS1` when given and `spu` as `PPS2` when given.
    /// Without `fi_di` the request proposes to continue with `Fd` and `Dd`.
    ///
    /// # Errors
    ///
    /// [`PpsError::InvalidType`] when `t` is above 15.
    ///
    /// Source: ISO/IEC 7816-3:2006 §9.2.
    pub const fn request(t: u8, fi_di: Option<FiDi>, spu: Option<u8>) -> Result<Self, PpsError> {
        let pps1 = match fi_di {
            Some(v) => Some(v.to_byte()),
            None => None,
        };
        Self::new(t, pps1, spu, None)
    }

    /// Parses a PPS request or response: `PPSS` is `FF`, bit 8 of `PPS0` is 0, bits 5 to 7 say which of
    /// `PPS1` to `PPS3` follow, and the exclusive-or of the whole frame is `00`.
    ///
    /// # Errors
    ///
    /// A [`PpsError`] naming the first rule the bytes break.
    ///
    /// Source: ISO/IEC 7816-3:2006 §9.2.
    pub fn parse(bytes: &[u8]) -> Result<Self, PpsError> {
        let [lead, format, rest @ ..] = bytes else {
            return Err(PpsError::TooShort);
        };
        if rest.is_empty() {
            return Err(PpsError::TooShort);
        }
        if *lead != PPSS {
            return Err(PpsError::BadPpss { ppss: *lead });
        }
        if format & PPS0_RESERVED_BIT != 0 {
            return Err(PpsError::ReservedBit);
        }
        let announced = [PPS1_BIT, PPS2_BIT, PPS3_BIT]
            .iter()
            .filter(|&&bit| format & bit != 0)
            .count();
        // Optional bytes plus PCK.
        match rest.len().cmp(&(announced + 1)) {
            core::cmp::Ordering::Less => return Err(PpsError::Truncated),
            core::cmp::Ordering::Greater => return Err(PpsError::TrailingBytes),
            core::cmp::Ordering::Equal => {}
        }
        if bytes.iter().fold(0, |acc, b| acc ^ b) != 0 {
            return Err(PpsError::BadCheck);
        }
        let mut optional = rest.iter().copied();
        let mut take = |bit: u8| {
            if format & bit != 0 {
                optional.next()
            } else {
                None
            }
        };
        let first = take(PPS1_BIT);
        let second = take(PPS2_BIT);
        let third = take(PPS3_BIT);
        Ok(Self {
            t: format & 0x0F,
            pps1: first,
            pps2: second,
            pps3: third,
        })
    }

    /// The format byte `PPS0`: the presence bits 5 to 7 and the type in bits 4 to 1.
    #[must_use]
    pub const fn pps0(&self) -> u8 {
        let mut b = self.t;
        if self.pps1.is_some() {
            b |= PPS1_BIT;
        }
        if self.pps2.is_some() {
            b |= PPS2_BIT;
        }
        if self.pps3.is_some() {
            b |= PPS3_BIT;
        }
        b
    }

    /// The protocol type `T`, bits 4 to 1 of `PPS0`.
    #[must_use]
    pub const fn protocol(&self) -> u8 {
        self.t
    }

    /// `PPS1`, raw, when present.
    #[must_use]
    pub const fn pps1(&self) -> Option<u8> {
        self.pps1
    }

    /// `PPS2`, raw, when present.
    #[must_use]
    pub const fn pps2(&self) -> Option<u8> {
        self.pps2
    }

    /// `PPS3`, raw, when present (reserved for future use).
    #[must_use]
    pub const fn pps3(&self) -> Option<u8> {
        self.pps3
    }

    /// `PPS1` decoded as `TA1`; `Fd` and `Dd` when `PPS1` is absent. No range is applied (see the module note).
    ///
    /// # Errors
    ///
    /// [`FiDiError`] for a reserved value.
    ///
    /// Source: ISO/IEC 7816-3:2006 §9.2.
    pub const fn fi_di(&self) -> Result<FiDi, FiDiError> {
        match self.pps1 {
            Some(b) => FiDi::from_byte(b),
            None => Ok(FiDi::DEFAULT),
        }
    }

    /// The length of the encoded frame, 3 to [`MAX_PPS_LEN`].
    #[must_use]
    pub const fn len(&self) -> usize {
        3 + self.pps1.is_some() as usize
            + self.pps2.is_some() as usize
            + self.pps3.is_some() as usize
    }

    /// Always false: a frame has at least `PPSS`, `PPS0` and `PCK`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Encodes the frame, `PCK` included; the first [`Pps::len`] bytes of the array are the frame.
    ///
    /// Source: ISO/IEC 7816-3:2006 §9.2 (the exclusive-or of `PPSS` to `PCK` is `00`).
    #[must_use]
    pub fn encode(&self) -> [u8; MAX_PPS_LEN] {
        let mut out = [0u8; MAX_PPS_LEN];
        out[0] = PPSS;
        out[1] = self.pps0();
        let mut n = 2;
        for b in [self.pps1, self.pps2, self.pps3].into_iter().flatten() {
            out[n] = b;
            n += 1;
        }
        out[n] = out[..n].iter().fold(0, |acc, b| acc ^ b);
        out
    }

    /// Judges `response` against `self`, the request.
    ///
    /// The exchange is successful when the types are equal and each of bits 5 to 7 of the response `PPS0` is either
    /// the request's or 0, with the byte echoed unchanged when the bit stays 1. What it fixed is returned: without
    /// `PPS1` in the response, `Fd` and `Dd`; without `PPS2`, no SPU.
    ///
    /// # Errors
    ///
    /// An [`ExchangeError`] naming the first condition of §9.3 the response breaks.
    ///
    /// Source: ISO/IEC 7816-3:2006 §9.3.
    pub fn accepts(&self, response: &Self) -> Result<Negotiated, ExchangeError> {
        if response.t != self.t {
            return Err(ExchangeError::TypeDiffers);
        }
        for (which, req, resp) in [
            (1, self.pps1, response.pps1),
            (2, self.pps2, response.pps2),
            (3, self.pps3, response.pps3),
        ] {
            match (req, resp) {
                (None, Some(_)) => return Err(ExchangeError::ByteAdded { which }),
                (Some(a), Some(b)) if a != b => return Err(ExchangeError::ByteChanged { which }),
                (_, None) | (Some(_), Some(_)) => {}
            }
        }
        let fi_di = response.fi_di().map_err(ExchangeError::Pps1)?;
        Ok(Negotiated {
            protocol: response.t,
            fi_di,
            pps2: response.pps2,
            pps3: response.pps3,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_without_options_is_three_bytes() {
        // constructed: PPSS FF, PPS0 01 (T=1), PCK = FF ^ 01
        let p = Pps::new(1, None, None, None).unwrap();
        assert_eq!(&p.encode()[..p.len()], &[0xFF, 0x01, 0xFE]);
    }
}
