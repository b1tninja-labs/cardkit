//! The structure of the historical bytes of an Answer-to-Reset: the category indicator byte, the
//! COMPACT-TLV data objects and the status indicator.
//!
//! Source: ISO/IEC 7816-4:2005 §8.1.1.1 to §8.1.1.4, read through the `primarysource` ISO
//! collection on 2026-12-15. The text of Table 83 and of the prose extracted cleanly. Tables 85 to
//! 88 (card service data, the three software function tables) extracted with their bit rows in
//! order but Table 88 has run-together cells in its channel rows, so only its two leading bits are
//! decoded here ([`CardCapabilities`]); the rest are returned raw. Proprietary formats and the
//! content of each data object are not decoded.

use crate::StatusWord;

/// What the first historical byte says about the format of the rest.
///
/// Source: ISO/IEC 7816-4:2005 §8.1.1.1, Table 83.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    /// `00`: COMPACT-TLV data objects, then a mandatory three-byte status indicator.
    StatusAtEnd,
    /// `10`: the next byte is the DIR data reference (§8.1.1.4), whose coding is out of scope.
    DirDataReference,
    /// `80`: COMPACT-TLV data objects; the last may be a status indicator of one to three bytes.
    CompactTlv,
    /// `81` to `8F`: reserved for future use.
    Reserved(u8),
    /// Any other value: a proprietary format, not parsed.
    Proprietary(u8),
}

impl Category {
    /// Reads the category indicator byte.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        match byte {
            0x00 => Self::StatusAtEnd,
            0x10 => Self::DirDataReference,
            0x80 => Self::CompactTlv,
            0x81..=0x8F => Self::Reserved(byte),
            _ => Self::Proprietary(byte),
        }
    }
}

/// Why historical bytes did not parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoricalError {
    /// There are no bytes: a card with no historical bytes has no category indicator.
    Empty,
    /// Category `00` needs the three-byte status indicator at the end and fewer bytes follow
    /// the category indicator (§8.1.1.1).
    StatusIndicatorMissing,
    /// Category `10` needs the DIR data reference byte (§8.1.1.4).
    DirDataReferenceMissing,
    /// A COMPACT-TLV data object announces more value bytes than remain (§8.1.1.1).
    TruncatedObject {
        /// Offset of the compact header from the first byte after the category indicator.
        offset: usize,
    },
}

/// A COMPACT-TLV data object: a compact header byte `XY` and `Y` value bytes.
///
/// Source: ISO/IEC 7816-4:2005 §8.1.1.1 (a BER-TLV object with tag `4X` and length `0Y` "can be
/// converted into a COMPACT-TLV data object consisting of a byte set to 'XY' called compact
/// header and a value field of Y bytes").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactObject<'a> {
    /// The compact header `XY`.
    pub header: u8,
    /// The `Y` value bytes.
    pub value: &'a [u8],
}

/// What a compact header names, by the assignments of §8.1.1.2 and §8.1.1.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    /// `1Y` or `2Y`: country or issuer indicator (§8.1.1.2.1).
    CountryOrIssuer,
    /// `FY`: application identifier (§8.1.1.2.2).
    ApplicationIdentifier,
    /// `31`: card service data byte (§8.1.1.2.3).
    CardServiceData,
    /// `4Y`: initial access data (§8.1.1.2.4).
    InitialAccessData,
    /// `5Y`: card issuer's data, not defined in ISO/IEC 7816 (§8.1.1.2.5).
    CardIssuerData,
    /// `6Y`: pre-issuing data, not defined in ISO/IEC 7816 (§8.1.1.2.6).
    PreIssuingData,
    /// `71`, `72` or `73`: card capabilities, one to three software function tables (§8.1.1.2.7).
    CardCapabilities,
    /// `81`, `82` or `83`: status indicator of one, two or three bytes (§8.1.1.3).
    StatusIndicator,
    /// Any other header: not assigned in the text read.
    Other,
}

impl CompactObject<'_> {
    /// Names the object by its header.
    #[must_use]
    pub const fn kind(&self) -> ObjectKind {
        match self.header {
            0x10..=0x2F => ObjectKind::CountryOrIssuer,
            0xF0..=0xFF => ObjectKind::ApplicationIdentifier,
            0x31 => ObjectKind::CardServiceData,
            0x40..=0x4F => ObjectKind::InitialAccessData,
            0x50..=0x5F => ObjectKind::CardIssuerData,
            0x60..=0x6F => ObjectKind::PreIssuingData,
            0x71..=0x73 => ObjectKind::CardCapabilities,
            0x81..=0x83 => ObjectKind::StatusIndicator,
            _ => ObjectKind::Other,
        }
    }
}

/// The status indicator: a life cycle status byte and/or two processing status bytes, raw.
///
/// Source: ISO/IEC 7816-4:2005 §8.1.1.3. "LCS ... the value '00' indicates that the status is not
/// reported" and for SW1-SW2 "the value '0000' indicates that the status is not reported"; both
/// are returned as they are, and the field is `None` only when the indicator does not have it
/// (a one-byte indicator has no SW1-SW2, a two-byte one has no LCS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusIndicator {
    /// Card life cycle status byte (interpreted by §5.3.3.2, Table 13, not read here).
    pub lcs: Option<u8>,
    /// Processing status bytes.
    pub sw: Option<StatusWord>,
}

/// The first two bits of the third software function table.
///
/// Source: ISO/IEC 7816-4:2005 §8.1.1.2.7, Table 88 (bit 8: command chaining; bit 7: extended Lc
/// and Le fields). The logical-channel bits are not decoded: their rows ran together in the
/// extracted text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CardCapabilities {
    /// The third software function table byte, raw.
    pub third_table: u8,
}

impl CardCapabilities {
    /// Bit 8: the card supports command chaining (§5.1.1.1).
    #[must_use]
    pub const fn command_chaining(self) -> bool {
        self.third_table & 0x80 != 0
    }

    /// Bit 7: the card handles extended Lc and Le fields (§5.1).
    #[must_use]
    pub const fn extended_lc_and_le(self) -> bool {
        self.third_table & 0x40 != 0
    }
}

/// Parsed historical bytes, borrowing from the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Historical<'a> {
    category: Category,
    /// The bytes after the category indicator that are COMPACT-TLV data objects.
    objects: &'a [u8],
    /// The three trailing status bytes of category `00`, or the DIR data reference of `10`.
    tail: &'a [u8],
}

impl<'a> Historical<'a> {
    /// Splits historical bytes (for example [`Atr::historical_bytes`](crate::Atr::historical_bytes)).
    ///
    /// For category `00` the last three bytes are the status indicator and the bytes between are
    /// COMPACT-TLV objects; for `80` all the bytes are objects. For `10` the one following byte is
    /// the DIR data reference. For reserved and proprietary categories the rest is not parsed.
    /// Every object's length is checked at parse time.
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.1.1.1 to §8.1.1.4.
    ///
    /// # Errors
    ///
    /// [`HistoricalError`].
    pub fn parse(bytes: &'a [u8]) -> Result<Self, HistoricalError> {
        let [first, rest @ ..] = bytes else {
            return Err(HistoricalError::Empty);
        };
        let category = Category::from_byte(*first);
        let (objects, tail) = match category {
            Category::StatusAtEnd => {
                let split = rest
                    .len()
                    .checked_sub(3)
                    .ok_or(HistoricalError::StatusIndicatorMissing)?;
                rest.split_at(split)
            }
            Category::DirDataReference => {
                if rest.is_empty() {
                    return Err(HistoricalError::DirDataReferenceMissing);
                }
                rest.split_at(0)
            }
            Category::CompactTlv => (rest, &rest[rest.len()..]),
            Category::Reserved(_) | Category::Proprietary(_) => (&rest[..0], rest),
        };
        let this = Self {
            category,
            objects,
            tail,
        };
        if matches!(category, Category::StatusAtEnd | Category::CompactTlv) {
            for object in this.objects() {
                object?;
            }
        }
        Ok(this)
    }

    /// The category indicator.
    #[must_use]
    pub const fn category(&self) -> Category {
        self.category
    }

    /// The COMPACT-TLV data objects, in order; empty for categories `10`, reserved and
    /// proprietary.
    pub fn objects(&self) -> impl Iterator<Item = Result<CompactObject<'a>, HistoricalError>> {
        let all = self.objects;
        let mut offset = 0;
        core::iter::from_fn(move || {
            let header = *all.get(offset)?;
            let len = usize::from(header & 0x0F);
            let start = offset + 1;
            let Some(value) = all.get(start..start + len) else {
                let at = offset;
                offset = all.len();
                return Some(Err(HistoricalError::TruncatedObject { offset: at }));
            };
            offset = start + len;
            Some(Ok(CompactObject { header, value }))
        })
    }

    /// The DIR data reference byte of category `10`, raw.
    #[must_use]
    pub fn dir_data_reference(&self) -> Option<u8> {
        match self.category {
            Category::DirDataReference => self.tail.first().copied(),
            _ => None,
        }
    }

    /// The status indicator: the last three bytes of category `00`, or the last object of
    /// category `80` when its header is `81`, `82` or `83`. `None` otherwise.
    #[must_use]
    pub fn status_indicator(&self) -> Option<StatusIndicator> {
        match self.category {
            Category::StatusAtEnd => match *self.tail {
                [lcs, sw1, sw2] => Some(StatusIndicator {
                    lcs: Some(lcs),
                    sw: Some(StatusWord::new(sw1, sw2)),
                }),
                _ => None,
            },
            Category::CompactTlv => {
                let last = self.objects().last()?.ok()?;
                if last.kind() != ObjectKind::StatusIndicator {
                    return None;
                }
                match *last.value {
                    [lcs] => Some(StatusIndicator {
                        lcs: Some(lcs),
                        sw: None,
                    }),
                    [sw1, sw2] => Some(StatusIndicator {
                        lcs: None,
                        sw: Some(StatusWord::new(sw1, sw2)),
                    }),
                    [lcs, sw1, sw2] => Some(StatusIndicator {
                        lcs: Some(lcs),
                        sw: Some(StatusWord::new(sw1, sw2)),
                    }),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The card capabilities object, if present and with a third software function table
    /// (header `73`).
    #[must_use]
    pub fn card_capabilities(&self) -> Option<CardCapabilities> {
        self.objects().filter_map(Result::ok).find_map(|object| {
            match (object.kind(), object.value) {
                (ObjectKind::CardCapabilities, [_, _, third]) => Some(CardCapabilities {
                    third_table: *third,
                }),
                _ => None,
            }
        })
    }
}
