//! EF.ATR and EF.DIR: where they are and how the data elements of the Answer-to-Reset's historical bytes appear
//! inside EF.ATR.
//!
//! Source: ISO/IEC 7816-4:2005 §8.1.1.1 ("Any interindustry data element defined hereafter may be present in
//! EF.ATR. If present in EF.ATR, it shall appear in a BER-TLV data object, i.e., a tag field set to '4X', a
//! length field set to '0Y' and a value field of Y bytes", the BER-TLV form of the COMPACT-TLV `XY`), §8.2.1.1
//! (paths and short identifier), §5.3.3.2 (tag `48`, the card life cycle status byte). Read from the PDF with
//! `pdftotext -raw`.

use crate::fcp::LifeCycle;
use crate::historical::{
    CapabilityTables, CardCapabilities, CardServiceData, CompactObject, ObjectKind,
};
use crate::initial::{InitialAccess, InitialAccessError};
use crate::tlv::{Tlv, TlvError, tlv_objects};

/// The path of EF.DIR: the MF `3F00` and the file identifier `2F00`.
///
/// Source: ISO/IEC 7816-4:2005 §8.2.1.1 ("the path '3F002F00' references EF.DIR").
pub const EF_DIR_PATH: [u8; 4] = [0x3F, 0x00, 0x2F, 0x00];

/// The path of EF.ATR.
///
/// Source: ISO/IEC 7816-4:2005 §8.2.1.1 ("the path '3F002F01' references EF.ATR").
pub const EF_ATR_PATH: [u8; 4] = [0x3F, 0x00, 0x2F, 0x01];

/// The short EF identifier of EF.DIR at MF level, 30 (`11110`).
///
/// Source: ISO/IEC 7816-4:2005 §8.2.1.1.
pub const EF_DIR_SHORT_ID: u8 = 30;

impl<'a> Tlv<'a> {
    /// The COMPACT-TLV form of a BER-TLV data object with a tag `4X`, a length `0Y` and `Y` value bytes: the
    /// header `XY`. `None` for any other object.
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.1.1.1.
    #[must_use]
    pub fn to_compact(&self) -> Option<CompactObject<'a>> {
        let tag = u8::try_from(self.tag).ok().filter(|t| t & 0xF0 == 0x40)?;
        if self.value.len() > 0x0F {
            return None;
        }
        #[allow(clippy::cast_possible_truncation)] // checked just above
        let y = self.value.len() as u8;
        Some(CompactObject {
            header: ((tag & 0x0F) << 4) | y,
            value: self.value,
        })
    }
}

/// The content of EF.ATR: a set of BER-TLV data objects.
///
/// Source: ISO/IEC 7816-4:2005 §8.2.1.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EfAtr<'a> {
    content: &'a [u8],
}

impl<'a> EfAtr<'a> {
    /// Wraps the bytes read from EF.ATR.
    #[must_use]
    pub const fn new(content: &'a [u8]) -> Self {
        Self { content }
    }

    /// The BER-TLV data objects, in order.
    pub fn objects(&self) -> impl Iterator<Item = Result<Tlv<'a>, TlvError>> {
        tlv_objects(self.content)
    }

    /// The first data element of `kind` in its `4X`-`0Y` form. A malformed object ends the search.
    fn find(&self, kind: ObjectKind) -> Option<CompactObject<'a>> {
        self.objects()
            .map_while(Result::ok)
            .filter_map(|t| t.to_compact())
            .find(|c| c.kind() == kind)
    }

    /// The software function tables of the first card capabilities data object (tag `47`, one to three value
    /// bytes). A malformed object ends the search.
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.1.1.2.7, §8.1.1.1 (a `4X`-`0Y` object in EF.ATR is the compact `XY`).
    #[must_use]
    pub fn capability_tables(&self) -> Option<CapabilityTables> {
        self.objects()
            .map_while(Result::ok)
            .filter_map(|t| t.to_compact())
            .find_map(|c| c.capability_tables())
    }

    /// The third software function table stated in EF.ATR (tag `47` of three value bytes). Combine it with
    /// the historical bytes' by [`StatedCapabilities`](crate::StatedCapabilities).
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1, §5.1.1.1, §8.1.1.2.7 (Table 88).
    #[must_use]
    pub fn card_capabilities(&self) -> Option<CardCapabilities> {
        self.objects()
            .map_while(Result::ok)
            .filter_map(|t| t.to_compact())
            .find_map(|c| c.capability_tables()?.capabilities)
    }

    /// The card service data byte (tag `43`, one byte).
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.1.1.2.3, §8.1.1.1.
    #[must_use]
    pub fn card_service_data(&self) -> Option<CardServiceData> {
        match *self.find(ObjectKind::CardServiceData)?.value {
            [b] => Some(CardServiceData(b)),
            _ => None,
        }
    }

    /// The initial access data (tag `44`, compact header `4Y`): the command it stands for.
    ///
    /// The result is `None` when there is no such object; the inner result is an error for a length or a first byte
    /// the standard does not define.
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.1.1.2.4, §8.1.2 ("tag '44' in EF.ATR").
    #[must_use]
    pub fn initial_access(&self) -> Option<Result<InitialAccess<'a>, InitialAccessError>> {
        self.find(ObjectKind::InitialAccessData)
            .map(|c| InitialAccess::from_value(c.value))
    }

    /// The card life cycle status byte (tag `48`, length 1).
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.3.3.2 ("Referenced by tag '48', a card LCS byte may be present in EF.ATR").
    #[must_use]
    pub fn card_life_cycle(&self) -> Option<LifeCycle> {
        self.objects()
            .map_while(Result::ok)
            .find(|t| t.tag == 0x48)
            .and_then(|t| match *t.value {
                [b] => Some(LifeCycle::from_byte(b)),
                _ => None,
            })
    }
}
