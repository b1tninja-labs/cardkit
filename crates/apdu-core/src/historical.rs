//! The structure of the historical bytes of an Answer-to-Reset: the category indicator byte, the
//! COMPACT-TLV data objects and the status indicator.
//!
//! Source: ISO/IEC 7816-4:2005 §8.1.1.1 to §8.1.1.4, read through the `primarysource` ISO
//! collection on 2026-12-15. The text of Table 83 and of the prose extracted cleanly. Tables 85 to
//! 88 (card service data, the three software function tables) extracted with their bit rows in
//! order. Table 88 prints its two channel-assignment rows with one cell blank and the other set; the
//! extracted text lost which cell, and the page's content stream (double space in the bit string)
//! settles it: by the card is bit 5, by the interface device is bit 4. Tables 85 to 88 are decoded
//! ([`CardServiceData`], [`SelectionMethods`], [`DataCodingByte`], [`CardCapabilities`]). Proprietary
//! formats, country and issuer data and the content of the other data objects are not decoded.

use crate::fcp::LifeCycle;
use crate::{Class, StatusWord};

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

/// A country indicator: a country code of three quartets and the national data that follows.
///
/// Source: ISO/IEC 7816-4:2005 §8.1.1.2.1, Table 84 ("a country code (three quartets with values from '0' to
/// '9', see ISO 3166-1) followed by subsequent data (at least one quartet) ... odd number of quartets"). What the
/// country code means is ISO 3166-1, which is not read here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CountryIndicator<'a> {
    /// The three decimal digits of the country code as a number, 0 to 999.
    pub code: u16,
    /// The quartet after the code (bits 4 to 1 of the second byte), the first of the national data.
    pub first_national_quartet: u8,
    /// The remaining national data bytes.
    pub rest: &'a [u8],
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

impl<'a> CompactObject<'a> {
    /// Reads a `1Y` object as a country indicator: `None` for another header, for fewer than two value bytes, or
    /// when a quartet of the country code is not a decimal digit. A `2Y` issuer identification number is
    /// ISO/IEC 7812-1, which is not read here, and stays raw.
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.1.1.2.1.
    #[must_use]
    pub fn country_indicator(&self) -> Option<CountryIndicator<'a>> {
        if self.header & 0xF0 != 0x10 {
            return None;
        }
        let [b0, b1, rest @ ..] = self.value else {
            return None;
        };
        let digits = [b0 >> 4, b0 & 0x0F, b1 >> 4];
        if digits.iter().any(|&d| d > 9) {
            return None;
        }
        Some(CountryIndicator {
            code: u16::from(digits[0]) * 100 + u16::from(digits[1]) * 10 + u16::from(digits[2]),
            first_national_quartet: b1 & 0x0F,
            rest,
        })
    }
}

impl CompactObject<'_> {
    /// The software function tables of a card capabilities object (header `71` with one value byte, `72`
    /// with two, `73` with three); `None` for another header or another length.
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.1.1.2.7.
    #[must_use]
    pub fn capability_tables(&self) -> Option<CapabilityTables> {
        if self.kind() != ObjectKind::CardCapabilities {
            return None;
        }
        let (first, second, third) = match *self.value {
            [first] => (first, None, None),
            [first, second] => (first, Some(second), None),
            [first, second, third] => (first, Some(second), Some(third)),
            _ => return None,
        };
        Some(CapabilityTables {
            selection_methods: SelectionMethods(first),
            data_coding: second.map(DataCodingByte),
            capabilities: third.map(|third_table| CardCapabilities { third_table }),
        })
    }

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
    /// Card life cycle status byte, raw ([`StatusIndicator::life_cycle`] reads it by §5.3.3.2, Table 13).
    pub lcs: Option<u8>,
    /// Processing status bytes.
    pub sw: Option<StatusWord>,
}

impl StatusIndicator {
    /// The life cycle status byte read by Table 13; `00` is [`LifeCycle::NoInformation`] ("the status is not
    /// reported").
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.1.1.3, §5.3.3.2.
    #[must_use]
    pub fn life_cycle(&self) -> Option<LifeCycle> {
        self.lcs.map(LifeCycle::from_byte)
    }
}

/// The third software function table (command chaining, length fields and logical channels).
///
/// Source: ISO/IEC 7816-4:2005 §8.1.1.2.7, Table 88: bit 8 command chaining (§5.1.1.1); bit 7
/// extended Lc and Le fields (§5.1); bits 5 and 4 logical channel number assignment (§7.1.2);
/// bits 3 to 1 maximum number of logical channels (§5.1.1, §5.1.1.2); bit 6 RFU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CardCapabilities {
    /// The third software function table byte, raw.
    pub third_table: u8,
}

/// Who assigns the logical channel number, from bits 5 and 4 of the third software function table.
///
/// Source: ISO/IEC 7816-4:2005 §8.1.1.2.7, Table 88. Bit 5 set is "by the card", bit 4 set is "by
/// the interface device", both clear is "no logical channel". The table does not say what both
/// set means; both flags are reported as they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelAssignment {
    /// Bit 5: the card assigns the channel number.
    pub by_card: bool,
    /// Bit 4: the interface device assigns the channel number.
    pub by_interface_device: bool,
}

impl ChannelAssignment {
    /// Both bits clear: "no logical channel".
    #[must_use]
    pub const fn no_logical_channel(self) -> bool {
        !self.by_card && !self.by_interface_device
    }
}

/// The maximum number of logical channels the card announces.
///
/// Source: ISO/IEC 7816-4:2005 §8.1.1.2.7, Table 88: with bits 3, 2, 1 named `y`, `z`, `t`, "not
/// all set to 1 means 4y+2z+t+1, i.e., from one to seven" and "y = z = t = 1 means eight or more".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaxChannels {
    /// One to seven channels.
    UpTo(u8),
    /// Eight or more.
    EightOrMore,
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

    /// Bits 5 and 4: who assigns the logical channel number (§7.1.2).
    #[must_use]
    pub const fn channel_assignment(self) -> ChannelAssignment {
        ChannelAssignment {
            by_card: self.third_table & 0x10 != 0,
            by_interface_device: self.third_table & 0x08 != 0,
        }
    }

    /// Bits 3 to 1: the maximum number of logical channels. The table gives this with the
    /// assignment bits and does not say it is void when no logical channel is announced, so it is
    /// decoded whatever bits 5 and 4 hold.
    #[must_use]
    pub const fn max_channels(self) -> MaxChannels {
        let ytz = self.third_table & 0x07;
        if ytz == 0x07 {
            MaxChannels::EightOrMore
        } else {
            MaxChannels::UpTo(ytz + 1)
        }
    }

    /// Bit 6, reserved for future use ("RFU" in Table 88), set.
    #[must_use]
    pub const fn rfu_bit_set(self) -> bool {
        self.third_table & 0x20 != 0
    }

    /// Which logical channels the logical channel bits let an interface device use.
    ///
    /// [`ChannelSupport::BasicOnly`] when bits 5 and 4 are both clear ("no logical channel") or the maximum
    /// number is one; [`ChannelSupport::FirstInterindustry`] for two to four channels ("only Table 2
    /// applies"); [`ChannelSupport::FurtherInterindustry`] for five or more ("Table 3 also applies").
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2, §8.1.1.2.7 (Table 88).
    #[must_use]
    pub const fn channel_support(self) -> ChannelSupport {
        if self.channel_assignment().no_logical_channel() {
            return ChannelSupport::BasicOnly;
        }
        match self.max_channels() {
            MaxChannels::UpTo(0 | 1) => ChannelSupport::BasicOnly,
            MaxChannels::UpTo(2..=4) => ChannelSupport::FirstInterindustry,
            MaxChannels::UpTo(_) | MaxChannels::EightOrMore => ChannelSupport::FurtherInterindustry,
        }
    }
}

/// The logical channels a class byte may refer to, for a given card. Ordered from the narrowest.
///
/// The announced maximum is not turned into a limit on the channel number: the standard gives a number of
/// channels and says which table applies, not which numbers within a table the card takes.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.1.2 ("Cards not supporting the mechanism (default value) shall use only
/// the basic channel"; four or less, "only Table 2 applies"; five or more, "Table 3 also applies").
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChannelSupport {
    /// The basic channel, number zero, only.
    BasicOnly,
    /// The first interindustry class bytes only (Table 2, channels 0 to 3).
    FirstInterindustry,
    /// The first and the further interindustry class bytes (Tables 2 and 3, channels 0 to 19).
    FurtherInterindustry,
}

impl ChannelSupport {
    /// Whether `cla` refers to a channel this allows. A class byte outside the two interindustry ranges
    /// carries no channel number and is allowed.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1, §5.1.1.2.
    #[must_use]
    pub const fn allows(self, cla: u8) -> bool {
        match Class::decode(cla).channel() {
            None | Some(0) => true,
            Some(channel) => match self {
                Self::BasicOnly => false,
                Self::FirstInterindustry => channel <= 3,
                Self::FurtherInterindustry => true,
            },
        }
    }
}

/// What a card states about chaining, extended fields and logical channels, taken from both places the
/// standard allows: the historical bytes and EF.ATR.
///
/// Source: ISO/IEC 7816-4:2005 §5.1, §5.1.1.1, §5.1.1.2 (each names "the historical bytes (see 8.1.1) or
/// ... EF.ATR (see 8.2.1.1)" and none gives either place precedence).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatedCapabilities {
    /// Command chaining is stated in either place. A card supporting it "shall indicate it" in one or the
    /// other (§5.1.1.1), so a clear bit in one does not take back a set bit in the other.
    pub command_chaining: bool,
    /// Extended Lc and Le fields are stated in either place: a card that states them in one "handles short
    /// and extended length fields" (§5.1).
    pub extended_lc_and_le: bool,
    /// The logical channels. `None` when both places have a third software function table and the two
    /// disagree: the standard does not say which holds, so nothing is decided here.
    pub channels: Option<ChannelSupport>,
}

impl StatedCapabilities {
    /// Combines the third software function table of the historical bytes and that of EF.ATR; `None` for a
    /// place that has none. With neither, the defaults of §5.1 and §5.1.1.2: no chaining, short fields
    /// only, the basic channel only.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1, §5.1.1.1, §5.1.1.2, §8.1.1.2.7.
    #[must_use]
    pub const fn from_sources(
        historical: Option<CardCapabilities>,
        ef_atr: Option<CardCapabilities>,
    ) -> Self {
        let (first, second) = match (historical, ef_atr) {
            (Some(a), Some(b)) => (a, b),
            (Some(a), None) | (None, Some(a)) => (a, a),
            (None, None) => {
                let none = CardCapabilities { third_table: 0 };
                (none, none)
            }
        };
        let (a, b) = (first.channel_support(), second.channel_support());
        Self {
            command_chaining: first.command_chaining() || second.command_chaining(),
            extended_lc_and_le: first.extended_lc_and_le() || second.extended_lc_and_le(),
            channels: if a as u8 == b as u8 { Some(a) } else { None },
        }
    }
}

/// How EF.DIR and EF.ATR are read, from the card service data byte.
///
/// Source: ISO/IEC 7816-4:2005 §8.1.1.2.3, Table 85 (bits 4 to 2: `100` READ BINARY, `000` READ
/// RECORD (S), `010` GET DATA, "any other value" reserved for future use).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirAtrAccess {
    /// `100`: by READ BINARY (transparent structure).
    ReadBinary,
    /// `000`: by READ RECORD (S) (record structure).
    ReadRecord,
    /// `010`: by GET DATA (TLV structure).
    GetData,
    /// Any other value of bits 4 to 2, carried raw (0 to 7).
    Reserved(u8),
}

/// The card service data byte (compact header `31`).
///
/// Source: ISO/IEC 7816-4:2005 §8.1.1.2.3, Table 85.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CardServiceData(pub u8);

impl CardServiceData {
    /// Bit 8: application selection by full DF name.
    #[must_use]
    pub const fn select_by_full_df_name(self) -> bool {
        self.0 & 0x80 != 0
    }

    /// Bit 7: application selection by partial DF name.
    #[must_use]
    pub const fn select_by_partial_df_name(self) -> bool {
        self.0 & 0x40 != 0
    }

    /// Bit 6: BER-TLV data objects available in EF.DIR.
    #[must_use]
    pub const fn ber_tlv_in_ef_dir(self) -> bool {
        self.0 & 0x20 != 0
    }

    /// Bit 5: BER-TLV data objects available in EF.ATR.
    #[must_use]
    pub const fn ber_tlv_in_ef_atr(self) -> bool {
        self.0 & 0x10 != 0
    }

    /// Bits 4 to 2: how EF.DIR and EF.ATR are accessed.
    #[must_use]
    pub const fn dir_atr_access(self) -> DirAtrAccess {
        match (self.0 >> 1) & 0x07 {
            0b100 => DirAtrAccess::ReadBinary,
            0b000 => DirAtrAccess::ReadRecord,
            0b010 => DirAtrAccess::GetData,
            other => DirAtrAccess::Reserved(other),
        }
    }

    /// Bit 1: `0` is "card with MF", `1` is "card without MF"; true when the card has no MF.
    #[must_use]
    pub const fn card_without_mf(self) -> bool {
        self.0 & 0x01 != 0
    }
}

/// The first software function table (selection methods).
///
/// Source: ISO/IEC 7816-4:2005 §8.1.1.2.7, Table 86.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectionMethods(pub u8);

impl SelectionMethods {
    /// Bit 8: DF selection by full DF name.
    #[must_use]
    pub const fn by_full_df_name(self) -> bool {
        self.0 & 0x80 != 0
    }

    /// Bit 7: DF selection by partial DF name.
    #[must_use]
    pub const fn by_partial_df_name(self) -> bool {
        self.0 & 0x40 != 0
    }

    /// Bit 6: DF selection by path.
    #[must_use]
    pub const fn by_path(self) -> bool {
        self.0 & 0x20 != 0
    }

    /// Bit 5: DF selection by file identifier.
    #[must_use]
    pub const fn by_file_identifier(self) -> bool {
        self.0 & 0x10 != 0
    }

    /// Bit 4: implicit DF selection.
    #[must_use]
    pub const fn implicit_df_selection(self) -> bool {
        self.0 & 0x08 != 0
    }

    /// Bit 3: short EF identifier supported.
    #[must_use]
    pub const fn short_ef_identifier(self) -> bool {
        self.0 & 0x04 != 0
    }

    /// Bit 2: record number supported.
    #[must_use]
    pub const fn record_number(self) -> bool {
        self.0 & 0x02 != 0
    }

    /// Bit 1: record identifier supported.
    #[must_use]
    pub const fn record_identifier(self) -> bool {
        self.0 & 0x01 != 0
    }
}

/// The behaviour of write functions, from bits 7 and 6 of the data coding byte.
///
/// Source: ISO/IEC 7816-4:2005 §8.1.1.2.7, Table 87.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteBehaviour {
    /// `00`: one-time write.
    OneTime,
    /// `01`: proprietary.
    Proprietary,
    /// `10`: write OR.
    Or,
    /// `11`: write AND.
    And,
}

/// The second software function table, the data coding byte.
///
/// Source: ISO/IEC 7816-4:2005 §8.1.1.2.7, Table 87. The same byte may be the second byte of the
/// file control parameter of tag `82` (Table 12), which [`FileDescriptor`](crate::FileDescriptor) reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataCodingByte(pub u8);

impl DataCodingByte {
    /// Bit 8: EFs of TLV structure supported.
    #[must_use]
    pub const fn tlv_efs_supported(self) -> bool {
        self.0 & 0x80 != 0
    }

    /// Bits 7 and 6: behaviour of the write functions.
    #[must_use]
    pub const fn write_behaviour(self) -> WriteBehaviour {
        match (self.0 >> 5) & 0b11 {
            0b00 => WriteBehaviour::OneTime,
            0b01 => WriteBehaviour::Proprietary,
            0b10 => WriteBehaviour::Or,
            _ => WriteBehaviour::And,
        }
    }

    /// Bits 4 to 1: the data unit size in quartets, "power of 2, e.g., 0001 = 2 quartets = one
    /// byte, default value": `2^value`, from 1 to 32 768 quartets.
    #[must_use]
    pub const fn data_unit_quartets(self) -> u16 {
        1 << (self.0 & 0x0F)
    }

    /// Bit 5: the value `FF` for the first byte of BER-TLV tag fields is valid (long private
    /// tags, constructed encoding) when set, invalid (padding, default) when clear.
    #[must_use]
    pub const fn ff_is_valid_tag_start(self) -> bool {
        self.0 & 0x10 != 0
    }
}

/// The software function tables present in a card capabilities object: one, two or three,
/// by header `71`, `72` or `73`.
///
/// Source: ISO/IEC 7816-4:2005 §8.1.1.2.7 ("either the first table, or the first two tables, or
/// the three tables").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilityTables {
    /// The first table (Table 86), always present.
    pub selection_methods: SelectionMethods,
    /// The second table (Table 87), present for headers `72` and `73`.
    pub data_coding: Option<DataCodingByte>,
    /// The third table (Table 88), present for header `73`.
    pub capabilities: Option<CardCapabilities>,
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

    /// The software function tables of the first card capabilities object whose length matches
    /// its header (header `71` with one byte, `72` with two, `73` with three).
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.1.1.2.7.
    #[must_use]
    pub fn capability_tables(&self) -> Option<CapabilityTables> {
        self.objects()
            .filter_map(Result::ok)
            .find_map(|object| object.capability_tables())
    }

    /// The card service data byte (header `31`, one byte), if present.
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.1.1.2.3, Table 85.
    #[must_use]
    pub fn card_service_data(&self) -> Option<CardServiceData> {
        self.objects().filter_map(Result::ok).find_map(|object| {
            match (object.kind(), object.value) {
                (ObjectKind::CardServiceData, [byte]) => Some(CardServiceData(*byte)),
                _ => None,
            }
        })
    }
}
