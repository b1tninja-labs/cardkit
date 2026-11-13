//! The Smart Card Device Class descriptor (CCID 1.1 §5.1), also used by ICCD 1.0 §5.1.
//!
//! Offsets come from `pdftotext -raw` of the CCID PDF (pp. 17-20), not from the layout
//! extraction, whose table is garbled; they sum to 54 bytes with no gaps.

use crate::{
    DescriptorType, Direction, EndpointDescriptor, InterfaceDescriptor, Kind, TransferType,
};

/// Length of the Smart Card Device Class descriptor, `bLength` 36h. CCID 1.1 §5.1 Table 5.1-1.
pub const CCID_DESCRIPTOR_LEN: usize = 54;

view! {
    /// Smart Card Device Class descriptor, 54 bytes, type 0x21. CCID 1.1 §5.1 Table 5.1-1.
    ///
    /// Parsing never judges the values; see [`CcidDescriptor::validate`].
    CcidDescriptor, kind: Kind::Ccid, ty: DescriptorType::SMART_CARD, min: 54
}

/// `bVoltageSupport`: voltages the reader can supply. CCID 1.1 §5.1 (offset 5).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VoltageSupport(pub u8);

impl VoltageSupport {
    /// Bits defined by CCID 1.1 §5.1: 01h 5.0 V, 02h 3.0 V, 04h 1.8 V.
    const KNOWN: u8 = 0x07;

    /// 01h: 5.0 V. CCID 1.1 §5.1.
    #[must_use]
    pub fn v5_0(self) -> bool {
        self.0 & 0x01 != 0
    }

    /// 02h: 3.0 V. CCID 1.1 §5.1.
    #[must_use]
    pub fn v3_0(self) -> bool {
        self.0 & 0x02 != 0
    }

    /// 04h: 1.8 V. CCID 1.1 §5.1.
    #[must_use]
    pub fn v1_8(self) -> bool {
        self.0 & 0x04 != 0
    }

    /// Bits other than the three voltages ("Other bits are RFU"). CCID 1.1 §5.1.
    #[must_use]
    pub fn unknown_bits(self) -> u8 {
        self.0 & !Self::KNOWN
    }
}

/// `dwProtocols`: ISO protocols supported. CCID 1.1 §5.1 (offset 6).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Protocols(pub u32);

impl Protocols {
    /// 0001h in the lower word: T=0. CCID 1.1 §5.1.
    #[must_use]
    pub fn t0(self) -> bool {
        self.0 & 0x0001 != 0
    }

    /// 0002h in the lower word: T=1. CCID 1.1 §5.1.
    #[must_use]
    pub fn t1(self) -> bool {
        self.0 & 0x0002 != 0
    }

    /// Everything except the T=0 and T=1 bits, including the upper word, which is RFU.
    /// CCID 1.1 §5.1 says these "must be set to zero".
    #[must_use]
    pub fn unknown_bits(self) -> u32 {
        self.0 & !0x0003
    }
}

/// `dwSynchProtocols`: synchronous protocols. CCID 1.1 §5.1 (offset 32).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SynchProtocols(pub u32);

impl SynchProtocols {
    /// 0001h: 2-wire protocol. CCID 1.1 §5.1.
    #[must_use]
    pub fn two_wire(self) -> bool {
        self.0 & 0x0001 != 0
    }

    /// 0002h: 3-wire protocol. CCID 1.1 §5.1.
    #[must_use]
    pub fn three_wire(self) -> bool {
        self.0 & 0x0002 != 0
    }

    /// 0004h: I2C protocol. CCID 1.1 §5.1.
    #[must_use]
    pub fn i2c(self) -> bool {
        self.0 & 0x0004 != 0
    }

    /// The raw value. This release "does not support" synchronous cards, so it should be 0
    /// (footnote 1 to Table 5.1-1).
    #[must_use]
    pub fn bits(self) -> u32 {
        self.0
    }
}

/// `dwMechanical`: card handling mechanisms. CCID 1.1 §5.1 (offset 36).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Mechanical(pub u32);

impl Mechanical {
    /// 00000001h: card accept mechanism. CCID 1.1 §5.1.
    #[must_use]
    pub fn accept(self) -> bool {
        self.0 & 0x01 != 0
    }

    /// 00000002h: card ejection mechanism. CCID 1.1 §5.1.
    #[must_use]
    pub fn eject(self) -> bool {
        self.0 & 0x02 != 0
    }

    /// 00000004h: card capture mechanism. CCID 1.1 §5.1.
    #[must_use]
    pub fn capture(self) -> bool {
        self.0 & 0x04 != 0
    }

    /// 00000008h: card lock/unlock mechanism. CCID 1.1 §5.1.
    #[must_use]
    pub fn lock(self) -> bool {
        self.0 & 0x08 != 0
    }

    /// Bits other than the four above.
    #[must_use]
    pub fn unknown_bits(self) -> u32 {
        self.0 & !0x0F
    }
}

/// `bPINSupport`: PIN features. CCID 1.1 §5.1 (offset 52).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PinSupport(pub u8);

impl PinSupport {
    /// 01h: PIN verification supported. CCID 1.1 §5.1.
    #[must_use]
    pub fn verification(self) -> bool {
        self.0 & 0x01 != 0
    }

    /// 02h: PIN modification supported. CCID 1.1 §5.1.
    #[must_use]
    pub fn modification(self) -> bool {
        self.0 & 0x02 != 0
    }

    /// Bits other than the two above; the table's range is 00h-03h.
    #[must_use]
    pub fn unknown_bits(self) -> u8 {
        self.0 & !0x03
    }
}

/// `wLcdLayout` decoded: "`XXYYh`", XX lines of YY characters. CCID 1.1 §5.1 (offset 50).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LcdLayout {
    /// XX, the high byte: number of lines.
    pub lines: u8,
    /// YY, the low byte: characters per line.
    pub chars_per_line: u8,
}

/// The level of exchange selected by `dwFeatures`. CCID 1.1 §5.1.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExchangeLevel {
    /// None of the level bits is set.
    Character,
    /// 00010000h.
    Tpdu,
    /// 00020000h.
    ShortApdu,
    /// 00040000h.
    ShortAndExtendedApdu,
    /// More than one level bit is set, which the table forbids; carries the mask of those set.
    Invalid(u32),
}

/// `dwFeatures`: intelligent features of the reader. CCID 1.1 §5.1 (offset 40).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Features(pub u32);

impl Features {
    /// 00000002h: automatic parameter configuration based on ATR data. CCID 1.1 §5.1.
    pub const AUTO_PARAMS_FROM_ATR: u32 = 0x0000_0002;
    /// 00000004h: automatic activation of ICC on inserting. CCID 1.1 §5.1.
    pub const AUTO_ACTIVATION: u32 = 0x0000_0004;
    /// 00000008h: automatic ICC voltage selection. CCID 1.1 §5.1.
    pub const AUTO_VOLTAGE: u32 = 0x0000_0008;
    /// 00000010h: automatic ICC clock frequency change. CCID 1.1 §5.1.
    pub const AUTO_CLOCK: u32 = 0x0000_0010;
    /// 00000020h: automatic baud rate change. CCID 1.1 §5.1.
    pub const AUTO_BAUD: u32 = 0x0000_0020;
    /// 00000040h: automatic parameters negotiation made by the CCID. CCID 1.1 §5.1.
    pub const AUTO_PARAM_NEGOTIATION: u32 = 0x0000_0040;
    /// 00000080h: automatic PPS made by the CCID. CCID 1.1 §5.1.
    pub const AUTO_PPS: u32 = 0x0000_0080;
    /// 00000100h: CCID can set the ICC in clock stop mode. CCID 1.1 §5.1.
    pub const CLOCK_STOP: u32 = 0x0000_0100;
    /// 00000200h: NAD value other than 00 accepted (T=1). CCID 1.1 §5.1.
    pub const NAD_NONZERO: u32 = 0x0000_0200;
    /// 00000400h: automatic IFSD exchange as first exchange (T=1). CCID 1.1 §5.1.
    pub const AUTO_IFSD: u32 = 0x0000_0400;
    /// 00010000h: TPDU level exchanges. CCID 1.1 §5.1.
    pub const LEVEL_TPDU: u32 = 0x0001_0000;
    /// 00020000h: short APDU level exchange. CCID 1.1 §5.1.
    pub const LEVEL_SHORT_APDU: u32 = 0x0002_0000;
    /// 00040000h: short and extended APDU level exchange. CCID 1.1 §5.1.
    pub const LEVEL_EXT_APDU: u32 = 0x0004_0000;
    /// 00100000h: USB wake-up signalling on card insertion and removal. Requires bit D5 of the
    /// configuration's `bmAttributes`. CCID 1.1 §5.1.
    pub const WAKEUP_ON_INSERT: u32 = 0x0010_0000;

    /// The three exchange-level bits. CCID 1.1 §5.1.
    const LEVEL_MASK: u32 = Self::LEVEL_TPDU | Self::LEVEL_SHORT_APDU | Self::LEVEL_EXT_APDU;

    /// Every bit the table defines.
    const KNOWN: u32 = Self::AUTO_PARAMS_FROM_ATR
        | Self::AUTO_ACTIVATION
        | Self::AUTO_VOLTAGE
        | Self::AUTO_CLOCK
        | Self::AUTO_BAUD
        | Self::AUTO_PARAM_NEGOTIATION
        | Self::AUTO_PPS
        | Self::CLOCK_STOP
        | Self::NAD_NONZERO
        | Self::AUTO_IFSD
        | Self::LEVEL_MASK
        | Self::WAKEUP_ON_INSERT;

    /// The raw 32-bit value.
    #[must_use]
    pub fn bits(self) -> u32 {
        self.0
    }

    fn has(self, mask: u32) -> bool {
        self.0 & mask != 0
    }

    /// 00000002h. CCID 1.1 §5.1.
    #[must_use]
    pub fn auto_params_from_atr(self) -> bool {
        self.has(Self::AUTO_PARAMS_FROM_ATR)
    }

    /// 00000004h. CCID 1.1 §5.1.
    #[must_use]
    pub fn auto_activation(self) -> bool {
        self.has(Self::AUTO_ACTIVATION)
    }

    /// 00000008h. CCID 1.1 §5.1.
    #[must_use]
    pub fn auto_voltage(self) -> bool {
        self.has(Self::AUTO_VOLTAGE)
    }

    /// 00000010h. CCID 1.1 §5.1.
    #[must_use]
    pub fn auto_clock(self) -> bool {
        self.has(Self::AUTO_CLOCK)
    }

    /// 00000020h. CCID 1.1 §5.1.
    #[must_use]
    pub fn auto_baud(self) -> bool {
        self.has(Self::AUTO_BAUD)
    }

    /// 00000040h. CCID 1.1 §5.1.
    #[must_use]
    pub fn auto_param_negotiation(self) -> bool {
        self.has(Self::AUTO_PARAM_NEGOTIATION)
    }

    /// 00000080h. CCID 1.1 §5.1.
    #[must_use]
    pub fn auto_pps(self) -> bool {
        self.has(Self::AUTO_PPS)
    }

    /// 00000100h. CCID 1.1 §5.1.
    #[must_use]
    pub fn clock_stop(self) -> bool {
        self.has(Self::CLOCK_STOP)
    }

    /// 00000200h. CCID 1.1 §5.1.
    #[must_use]
    pub fn nad_nonzero(self) -> bool {
        self.has(Self::NAD_NONZERO)
    }

    /// 00000400h. CCID 1.1 §5.1.
    #[must_use]
    pub fn auto_ifsd(self) -> bool {
        self.has(Self::AUTO_IFSD)
    }

    /// 00100000h. CCID 1.1 §5.1.
    #[must_use]
    pub fn wakeup_on_insert_remove(self) -> bool {
        self.has(Self::WAKEUP_ON_INSERT)
    }

    /// The exchange level: none of the level bits means character level. CCID 1.1 §5.1.
    #[must_use]
    pub fn exchange_level(self) -> ExchangeLevel {
        let set = self.0 & Self::LEVEL_MASK;
        match set {
            0 => ExchangeLevel::Character,
            Self::LEVEL_TPDU => ExchangeLevel::Tpdu,
            Self::LEVEL_SHORT_APDU => ExchangeLevel::ShortApdu,
            Self::LEVEL_EXT_APDU => ExchangeLevel::ShortAndExtendedApdu,
            many => ExchangeLevel::Invalid(many),
        }
    }

    /// Bits the table does not define: 00000001h, 00000800h, 00001000h-00008000h,
    /// 00080000h and everything from 00200000h up. Not an error: ICCD 1.0 uses 00000800h.
    #[must_use]
    pub fn unknown_bits(self) -> u32 {
        self.0 & !Self::KNOWN
    }
}

/// Whether a descriptor is to be judged as CCID or as ICCD. CCID 1.1 and ICCD 1.0 disagree on
/// the APDU-level rule (ICCD declares 0840h without 0002h), so the profile is chosen by
/// [`classify`](crate::classify) before validating.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum Profile {
    /// Judge by CCID 1.1 §5.1, §4.3 and §5.2.
    #[default]
    Ccid,
    /// Judge by the rules common to both documents only: the APDU-level, message-length and
    /// endpoint rules are skipped because ICCD 1.0 states different ones.
    Iccd,
}

/// What `validate` needs to know beyond the descriptor itself.
#[derive(Copy, Clone, Debug, Default)]
pub struct CcidContext<'a> {
    /// D5 of the configuration's `bmAttributes`, when the configuration is known.
    pub config_remote_wakeup: Option<bool>,
    /// The enclosing interface descriptor, when known (for `bNumEndpoints`).
    pub interface: Option<InterfaceDescriptor<'a>>,
    /// The interface's endpoint descriptors, when known; `None` skips the endpoint rules.
    pub endpoints: Option<&'a [EndpointDescriptor<'a>]>,
    /// Which document's rules to apply.
    pub profile: Profile,
}

/// A rule of CCID 1.1 that a descriptor breaks. Each is a finding, never a parse failure,
/// because real readers are sloppy.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CcidViolation {
    /// `dwProtocols` has bits other than T=0 and T=1 set (upper word included). §5.1.
    ProtocolsReservedBits(u32),
    /// `bVoltageSupport` has bits above 04h set. §5.1.
    VoltageReservedBits(u8),
    /// `dwSynchProtocols` is not zero. §5.1 footnote 1.
    SynchProtocolsNonZero(u32),
    /// More than one exchange-level bit is set; carries the bits set. §5.1.
    MultipleExchangeLevels(u32),
    /// Both 00000040h and 00000080h are set. §5.1.
    BothNegotiationAndPps,
    /// An APDU level is selected without 00000002h, or without 00000040h or 00000080h. §5.1.
    ApduLevelRequirementsUnmet {
        /// The `dwFeatures` value.
        features: u32,
    },
    /// 00100000h is set but D5 (remote wakeup) of the configuration's `bmAttributes` is clear.
    /// §5.1.
    WakeupBitWithoutRemoteWakeup,
    /// At extended APDU level `dwMaxCCIDMessageLength` is outside 261+10 to 65544+10. §5.1.
    MaxMessageLengthOutOfRange {
        /// The value found.
        value: u32,
    },
    /// Below the Bulk-OUT endpoint's `wMaxPacketSize` at a non-extended level. §5.1.
    MaxMessageLengthBelowPacketSize {
        /// The value found.
        value: u32,
        /// The Bulk-OUT `wMaxPacketSize`.
        packet_size: u16,
    },
    /// `bPINSupport` is above 03h. §5.1.
    PinSupportOutOfRange(u8),
    /// `bMaxCCIDBusySlots` is 0; the range is 01h-FFh. §5.1.
    MaxBusySlotsZero,
    /// `bNumEndpoints` is neither 2 nor 3. §4.3.
    EndpointCount(u8),
    /// No Bulk-IN endpoint. §5.2.
    MissingBulkIn,
    /// No Bulk-OUT endpoint. §5.2.
    MissingBulkOut,
    /// The Interrupt-IN endpoint number equals the Bulk-IN one. §5.2.3.
    InterruptSharesBulkInNumber(u8),
}

/// Smallest `dwMaxCCIDMessageLength` at extended APDU level: 261 plus the 10-byte header.
/// CCID 1.1 §5.1.
const EXT_MIN_MESSAGE: u32 = 261 + 10;
/// Largest `dwMaxCCIDMessageLength` at extended APDU level: 65544 plus the 10-byte header.
/// CCID 1.1 §5.1.
const EXT_MAX_MESSAGE: u32 = 65544 + 10;

/// Number of rules, which bounds the findings one descriptor can produce.
const MAX_VIOLATIONS: usize = 16;

struct Findings {
    items: [Option<CcidViolation>; MAX_VIOLATIONS],
    len: usize,
}

impl Findings {
    fn push(&mut self, v: CcidViolation) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(v);
            self.len += 1;
        }
    }
}

impl CcidDescriptor<'_> {
    accessors! {
        /// `bcdCCID`, offset 2: specification release in BCD (0110h for Rev 1.1).
        /// CCID 1.1 §5.1.
        bcd_ccid: u16 = u16_at @ 2;
        /// `bMaxSlotIndex`, offset 4: index of the highest slot; slots are consecutive from 00h.
        /// CCID 1.1 §5.1.
        max_slot_index: u8 = u8_at @ 4;
        /// `dwDefaultClock`, offset 10, in kHz. CCID 1.1 §5.1.
        default_clock_khz: u32 = u32_at @ 10;
        /// `dwMaximumClock`, offset 14, in kHz. CCID 1.1 §5.1.
        maximum_clock_khz: u32 = u32_at @ 14;
        /// `bNumClockSupported`, offset 18; 0 means default and maximum only. CCID 1.1 §5.1.
        num_clocks_supported: u8 = u8_at @ 18;
        /// `dwDataRate`, offset 19, in bps. CCID 1.1 §5.1.
        data_rate_bps: u32 = u32_at @ 19;
        /// `dwMaxDataRate`, offset 23, in bps. CCID 1.1 §5.1.
        max_data_rate_bps: u32 = u32_at @ 23;
        /// `bNumDataRatesSupported`, offset 27; 0 means every rate between the two limits.
        /// CCID 1.1 §5.1.
        num_data_rates_supported: u8 = u8_at @ 27;
        /// `dwMaxIFSD`, offset 28: maximum IFSD for T=1. CCID 1.1 §5.1.
        max_ifsd: u32 = u32_at @ 28;
        /// `dwMaxCCIDMessageLength`, offset 44. CCID 1.1 §5.1.
        max_message_length: u32 = u32_at @ 44;
        /// `bClassGetResponse`, offset 48; `FFh` echoes the APDU's class. CCID 1.1 §5.1.
        class_get_response: u8 = u8_at @ 48;
        /// `bClassEnvelope`, offset 49; `FFh` echoes the APDU's class. CCID 1.1 §5.1.
        class_envelope: u8 = u8_at @ 49;
        /// `bMaxCCIDBusySlots`, offset 53; 01h when the reader does not queue commands.
        /// CCID 1.1 §5.1.
        max_busy_slots: u8 = u8_at @ 53;
    }

    /// Number of slots, `bMaxSlotIndex + 1`. CCID 1.1 §5.1.
    #[must_use]
    pub fn slot_count(&self) -> u16 {
        u16::from(self.max_slot_index()) + 1
    }

    /// `bVoltageSupport`, offset 5. CCID 1.1 §5.1.
    #[must_use]
    pub fn voltage_support(&self) -> VoltageSupport {
        VoltageSupport(self.0[5])
    }

    /// `dwProtocols`, offset 6. CCID 1.1 §5.1.
    #[must_use]
    pub fn protocols(&self) -> Protocols {
        Protocols(crate::util::u32_at(self.0, 6))
    }

    /// `dwSynchProtocols`, offset 32. CCID 1.1 §5.1.
    #[must_use]
    pub fn synch_protocols(&self) -> SynchProtocols {
        SynchProtocols(crate::util::u32_at(self.0, 32))
    }

    /// `dwMechanical`, offset 36. CCID 1.1 §5.1.
    #[must_use]
    pub fn mechanical(&self) -> Mechanical {
        Mechanical(crate::util::u32_at(self.0, 36))
    }

    /// `dwFeatures`, offset 40. CCID 1.1 §5.1.
    #[must_use]
    pub fn features(&self) -> Features {
        Features(crate::util::u32_at(self.0, 40))
    }

    /// `wLcdLayout`, offset 50, as lines and characters per line; `None` for 0000h (no LCD).
    /// CCID 1.1 §5.1.
    #[must_use]
    pub fn lcd_layout(&self) -> Option<LcdLayout> {
        let v = crate::util::u16_at(self.0, 50);
        (v != 0).then(|| {
            let [chars_per_line, lines] = v.to_le_bytes();
            LcdLayout {
                lines,
                chars_per_line,
            }
        })
    }

    /// `bPINSupport`, offset 52. CCID 1.1 §5.1.
    #[must_use]
    pub fn pin_support(&self) -> PinSupport {
        PinSupport(self.0[52])
    }

    /// Checks the rules CCID 1.1 states about the values (design §3.5). Never needed to
    /// parse; a real reader may break several. Needs `ctx` for the rules that look beyond
    /// the descriptor, and skips a rule whose input is `None`.
    pub fn validate(&self, ctx: &CcidContext<'_>) -> impl Iterator<Item = CcidViolation> + use<> {
        let mut f = Findings {
            items: [None; MAX_VIOLATIONS],
            len: 0,
        };
        let ccid = ctx.profile == Profile::Ccid;
        let features = self.features();

        let proto = self.protocols().unknown_bits();
        if proto != 0 {
            f.push(CcidViolation::ProtocolsReservedBits(proto));
        }
        let volt = self.voltage_support().unknown_bits();
        if volt != 0 {
            f.push(CcidViolation::VoltageReservedBits(volt));
        }
        let synch = self.synch_protocols().bits();
        if synch != 0 {
            f.push(CcidViolation::SynchProtocolsNonZero(synch));
        }

        let level = features.bits() & Features::LEVEL_MASK;
        if level.count_ones() > 1 {
            f.push(CcidViolation::MultipleExchangeLevels(level));
        }
        if features.auto_param_negotiation() && features.auto_pps() {
            f.push(CcidViolation::BothNegotiationAndPps);
        }
        let apdu = features.bits() & (Features::LEVEL_SHORT_APDU | Features::LEVEL_EXT_APDU) != 0;
        if ccid
            && apdu
            && !(features.auto_params_from_atr()
                && (features.auto_param_negotiation() || features.auto_pps()))
        {
            f.push(CcidViolation::ApduLevelRequirementsUnmet {
                features: features.bits(),
            });
        }
        if features.wakeup_on_insert_remove() && ctx.config_remote_wakeup == Some(false) {
            f.push(CcidViolation::WakeupBitWithoutRemoteWakeup);
        }

        let message = self.max_message_length();
        if ccid && features.bits() & Features::LEVEL_EXT_APDU != 0 {
            if !(EXT_MIN_MESSAGE..=EXT_MAX_MESSAGE).contains(&message) {
                f.push(CcidViolation::MaxMessageLengthOutOfRange { value: message });
            }
        } else if ccid {
            let bulk_out = ctx.endpoints.and_then(|eps| {
                eps.iter().find(|e| {
                    e.direction() == Direction::Out && e.transfer_type() == TransferType::Bulk
                })
            });
            // No let chains: they need Rust 1.88 and the MSRV is 1.85.
            if let Some(ep) = bulk_out {
                if message < u32::from(ep.max_packet_size()) {
                    f.push(CcidViolation::MaxMessageLengthBelowPacketSize {
                        value: message,
                        packet_size: ep.max_packet_size(),
                    });
                }
            }
        }

        let pin = self.pin_support().0;
        if pin > 3 {
            f.push(CcidViolation::PinSupportOutOfRange(pin));
        }
        if self.max_busy_slots() == 0 {
            f.push(CcidViolation::MaxBusySlotsZero);
        }

        if ccid {
            if let Some(i) = ctx.interface {
                let n = i.num_endpoints();
                if !matches!(n, 2 | 3) {
                    f.push(CcidViolation::EndpointCount(n));
                }
            }
            if let Some(eps) = ctx.endpoints {
                let find = |dir: Direction, ty: TransferType| {
                    eps.iter()
                        .find(|e| e.direction() == dir && e.transfer_type() == ty)
                };
                let bulk_in = find(Direction::In, TransferType::Bulk);
                if bulk_in.is_none() {
                    f.push(CcidViolation::MissingBulkIn);
                }
                if find(Direction::Out, TransferType::Bulk).is_none() {
                    f.push(CcidViolation::MissingBulkOut);
                }
                if let (Some(b), Some(int)) =
                    (bulk_in, find(Direction::In, TransferType::Interrupt))
                {
                    if b.number() == int.number() {
                        f.push(CcidViolation::InterruptSharesBulkInNumber(b.number()));
                    }
                }
            }
        }
        f.items.into_iter().flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn features_known_mask_leaves_the_undefined_bits_visible() {
        assert_eq!(Features(0x0000_0001).unknown_bits(), 0x0000_0001);
        assert_eq!(Features(0x0000_0800).unknown_bits(), 0x0000_0800);
        assert_eq!(Features(0x0020_0000).unknown_bits(), 0x0020_0000);
        assert_eq!(Features(Features::KNOWN).unknown_bits(), 0);
    }

    #[test]
    fn bit_helpers_report_what_the_tables_define() {
        assert_eq!(VoltageSupport(0x0F).unknown_bits(), 0x08);
        assert_eq!(Protocols(0x0001_0003).unknown_bits(), 0x0001_0000);
        assert_eq!(PinSupport(0x07).unknown_bits(), 0x04);
        let m = Mechanical(0x0A);
        assert!(m.eject() && m.lock() && !m.accept() && !m.capture());
        let s = SynchProtocols(0x04);
        assert!(s.i2c() && !s.two_wire() && !s.three_wire());
    }

    #[test]
    fn a_short_descriptor_is_refused_before_any_field_is_read() {
        let mut b = [0u8; 53];
        b[0] = 53;
        b[1] = 0x21;
        assert!(matches!(
            CcidDescriptor::from_bytes(&b),
            Err(crate::Error::BadLength {
                kind: Kind::Ccid,
                min: 54,
                ..
            })
        ));
    }
}
