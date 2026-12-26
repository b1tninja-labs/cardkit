//! What the configuration descriptor says about a reader.

use apdu_exchange::Capabilities;
use ccid_proto::HEADER_LEN;
use usb_descriptors::{
    CcidContext, Configuration, Direction, EndpointDescriptor, ExchangeLevel, Features,
    InterfaceView, Profile, Protocols, SmartCardKind, TransferType, classify,
};

use crate::SetupError;

/// Largest short command APDU: 4 header bytes, Lc, 255 data bytes, Le. CCID 1.1 §6.1.4 (note:
/// "a short APDU T=1 block is 261 bytes").
const SHORT_MAX_COMMAND: usize = 261;
/// Largest short response APDU: 256 data bytes and `SW1 SW2` (CCID 1.1 §6.2.1 allows up to 65 538
/// at extended level; the short bound is the short Le of 256 plus the status word).
const SHORT_MAX_RESPONSE: usize = 258;

/// How many endpoint descriptors of the interface are read. A CCID interface has two or three
/// (CCID 1.1 §4.3); more is refused before this matters.
const MAX_ENDPOINTS: usize = 8;

/// An endpoint of the CCID interface. USB 2.0 §9.6.6, CCID 1.1 §5.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndpointInfo {
    /// `bEndpointAddress`, including the direction bit. CCID 1.1 §5.2.1, §5.2.2.
    pub address: u8,
    /// `wMaxPacketSize`, bits 10..0. CCID 1.1 §5.2.1, §5.2.2.
    pub max_packet_size: u16,
}

impl EndpointInfo {
    pub(crate) fn from_descriptor(e: &EndpointDescriptor<'_>) -> Self {
        Self {
            address: e.address(),
            max_packet_size: e.max_packet_size(),
        }
    }
}

/// The exchange level of a reader this crate can drive. CCID 1.1 §5.1 (`dwFeatures`),
/// §3.2.1, §3.2.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApduLevel {
    /// 00020000h: short APDUs only. CCID 1.1 §3.2.2: "only accepts short APDU".
    Short,
    /// 00040000h: short and extended APDUs. CCID 1.1 §3.2.2: "accepts both".
    Extended,
    /// 00010000h: the host sends the card's transmission blocks itself, here T=1 ones through
    /// [`T1Reader`](crate::T1Reader). CCID 1.1 §3.2.1.
    Tpdu,
}

/// A CCID reader as its configuration descriptor describes it, checked to be one this crate can
/// drive: CCID (not ICCD), two or three endpoints with a bulk pair, short or extended APDU level.
///
/// Built by [`ReaderInfo::from_configuration`]. Plain data (`Copy`), so a backend can read the
/// endpoint addresses and the interface number from it before it opens the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReaderInfo {
    /// `bInterfaceNumber`. USB 2.0 §9.6.5.
    pub interface_number: u8,
    /// `bAlternateSetting` of the chosen interface. USB 2.0 §9.6.5.
    pub alternate_setting: u8,
    /// The Bulk-OUT endpoint. CCID 1.1 §5.2.1.
    pub bulk_out: EndpointInfo,
    /// The Bulk-IN endpoint. CCID 1.1 §5.2.2.
    pub bulk_in: EndpointInfo,
    /// The Interrupt-IN endpoint, when the interface has one. CCID 1.1 §5.2.3.
    pub interrupt_in: Option<EndpointInfo>,
    /// `bMaxSlotIndex`. CCID 1.1 §5.1.
    pub max_slot_index: u8,
    /// `dwFeatures`, raw. CCID 1.1 §5.1.
    pub features: Features,
    /// The exchange level `dwFeatures` selects. CCID 1.1 §5.1.
    pub level: ApduLevel,
    /// `dwMaxCCIDMessageLength`: the largest message, header included. CCID 1.1 §5.1.
    pub max_message_length: u32,
    /// `dwProtocols`: the supported protocols (T=0, T=1). CCID 1.1 §5.1.
    pub protocols: Protocols,
    /// `bMaxCCIDBusySlots`. CCID 1.1 §5.1.
    pub max_busy_slots: u8,
    /// `dwMaxIFSD`, offset 28: the largest IFSD the reader takes for T=1. CCID 1.1 §5.1.
    pub max_ifsd: u32,
    /// `bNumClockSupported`, offset 18: how many clock frequencies `GET_CLOCK_FREQUENCIES`
    /// lists; 0 means the request need not be supported. CCID 1.1 §5.1, §5.3.2.
    pub num_clocks_supported: u8,
    /// `bNumDataRatesSupported`, offset 27: how many data rates `GET_DATA_RATES` lists; 0 means
    /// the request need not be supported. CCID 1.1 §5.1, §5.3.3.
    pub num_data_rates_supported: u8,
    /// `dwDefaultClock`, offset 10, in kHz: the clock that reads the ATR. CCID 1.1 §5.1, §1.2.
    pub default_clock_khz: u32,
    /// `dwMaximumClock`, offset 14, in kHz. CCID 1.1 §5.1.
    pub max_clock_khz: u32,
    /// `dwMaxDataRate`, offset 23, in bits per second. CCID 1.1 §5.1.
    pub max_data_rate_bps: u32,
}

impl ReaderInfo {
    /// Reads the first CCID interface of `configuration` (a configuration descriptor with all
    /// its subordinate descriptors, as `GET_DESCRIPTOR` returns it) and checks the class
    /// descriptor with `CcidDescriptor::validate`: the first finding is an error.
    ///
    /// # Errors
    ///
    /// [`SetupError`]: framing errors, no CCID interface, an ICCD interface, a missing class
    /// descriptor, the wrong number of endpoints, a missing bulk endpoint, a rule of CCID 1.1 the
    /// descriptor breaks, an unsupported exchange level, a `dwMaxCCIDMessageLength` that leaves
    /// no room.
    pub fn from_configuration(configuration: &[u8]) -> Result<Self, SetupError> {
        Self::parse(configuration, true, false, false)
    }

    /// As [`from_configuration`](Self::from_configuration) for a TPDU level reader
    /// (`dwFeatures` 00010000h), to be driven by [`T1Reader`](crate::T1Reader). CCID 1.1 §3.2.1.
    ///
    /// # Errors
    ///
    /// As [`from_configuration`](Self::from_configuration); any other level is
    /// [`SetupError::UnsupportedExchangeLevel`].
    pub fn from_tpdu_configuration(configuration: &[u8]) -> Result<Self, SetupError> {
        Self::parse(configuration, true, false, true)
    }

    /// As [`from_configuration`](Self::from_configuration) but the findings of
    /// `CcidDescriptor::validate` are ignored, for readers that are known to be sloppy (the
    /// `usb-descriptors` documentation: real readers break several rules). The structural checks
    /// (interface, endpoints, level, message length) still apply.
    ///
    /// # Errors
    ///
    /// As [`from_configuration`](Self::from_configuration), except
    /// [`SetupError::InvalidDescriptor`] is never returned.
    pub fn from_configuration_lenient(configuration: &[u8]) -> Result<Self, SetupError> {
        Self::parse(configuration, false, false, false)
    }

    /// Reads the first ICCD **bulk** interface (protocol 00h carrying the values ICCD 1.0 §5.1
    /// fixes) for [`IccdReader`](crate::IccdReader). Only the structural checks of
    /// [`from_configuration_lenient`](Self::from_configuration_lenient) apply: the CCID 1.1 rules
    /// of `CcidDescriptor::validate` are not ICCD's. Telling ICCD bulk from CCID is
    /// `usb_descriptors::classify`'s fingerprint, a heuristic.
    ///
    /// # Errors
    ///
    /// [`SetupError::NoIccdInterface`] without such an interface; otherwise as
    /// [`from_configuration_lenient`](Self::from_configuration_lenient). A character level ICCD
    /// is [`SetupError::UnsupportedExchangeLevel`].
    pub fn from_iccd_bulk_configuration(configuration: &[u8]) -> Result<Self, SetupError> {
        Self::parse(configuration, false, true, false)
    }

    fn parse(
        configuration: &[u8],
        strict: bool,
        iccd_bulk: bool,
        tpdu: bool,
    ) -> Result<Self, SetupError> {
        let cfg = Configuration::parse(configuration).map_err(SetupError::Descriptor)?;

        let view = choose_interface(&cfg, iccd_bulk)?;

        let interface = view.interface;
        let declared = interface.num_endpoints();
        if !matches!(declared, 2 | 3) {
            return Err(SetupError::EndpointCount(declared));
        }

        let descriptor = view
            .smart_card()
            .ok_or(SetupError::NoClassDescriptor)?
            .map_err(SetupError::Descriptor)?;

        let mut found: Option<[EndpointDescriptor<'_>; MAX_ENDPOINTS]> = None;
        let mut count = 0;
        for endpoint in view.endpoints() {
            let endpoint = endpoint.map_err(SetupError::Descriptor)?;
            if count < MAX_ENDPOINTS {
                found.get_or_insert([endpoint; MAX_ENDPOINTS])[count] = endpoint;
                count += 1;
            }
        }
        let endpoints: &[EndpointDescriptor<'_>] = match &found {
            Some(all) => &all[..count],
            None => &[],
        };
        let find = |direction: Direction, transfer: TransferType| {
            endpoints
                .iter()
                .find(|e| e.direction() == direction && e.transfer_type() == transfer)
        };
        let bulk_out =
            find(Direction::Out, TransferType::Bulk).ok_or(SetupError::MissingBulkOut)?;
        let bulk_in = find(Direction::In, TransferType::Bulk).ok_or(SetupError::MissingBulkIn)?;
        let interrupt_in = find(Direction::In, TransferType::Interrupt);

        let features = descriptor.features();
        let level = match features.exchange_level() {
            ExchangeLevel::ShortApdu if !tpdu => ApduLevel::Short,
            ExchangeLevel::ShortAndExtendedApdu if !tpdu => ApduLevel::Extended,
            ExchangeLevel::Tpdu if tpdu => ApduLevel::Tpdu,
            other => return Err(SetupError::UnsupportedExchangeLevel(other)),
        };

        if strict {
            let context = CcidContext {
                config_remote_wakeup: Some(cfg.header().attributes().remote_wakeup()),
                interface: Some(interface),
                endpoints: Some(endpoints),
                profile: Profile::Ccid,
            };
            if let Some(violation) = descriptor.validate(&context).next() {
                return Err(SetupError::InvalidDescriptor(violation));
            }
        }

        let max_message_length = descriptor.max_message_length();
        if usize::try_from(max_message_length).is_ok_and(|n| n <= HEADER_LEN) {
            return Err(SetupError::MaxMessageLengthTooSmall(max_message_length));
        }

        Ok(Self {
            interface_number: interface.number(),
            alternate_setting: interface.alternate_setting(),
            bulk_out: EndpointInfo::from_descriptor(bulk_out),
            bulk_in: EndpointInfo::from_descriptor(bulk_in),
            interrupt_in: interrupt_in.map(EndpointInfo::from_descriptor),
            max_slot_index: descriptor.max_slot_index(),
            features,
            level,
            max_message_length,
            protocols: descriptor.protocols(),
            max_busy_slots: descriptor.max_busy_slots(),
            max_ifsd: descriptor.max_ifsd(),
            num_clocks_supported: descriptor.num_clocks_supported(),
            num_data_rates_supported: descriptor.num_data_rates_supported(),
            default_clock_khz: descriptor.default_clock_khz(),
            max_clock_khz: descriptor.maximum_clock_khz(),
            max_data_rate_bps: descriptor.max_data_rate_bps(),
        })
    }

    /// The bytes of one message that are not header: `dwMaxCCIDMessageLength` minus 10.
    /// CCID 1.1 §6.1.4: "the block should never exceed dwMaxCCIDMessageLength-10".
    #[must_use]
    pub fn max_data_per_message(&self) -> usize {
        usize::try_from(self.max_message_length)
            .unwrap_or(usize::MAX)
            .saturating_sub(HEADER_LEN)
    }

    /// The [`Capabilities`] `apdu-exchange` needs.
    ///
    /// * `reader_resolves` is true at both APDU levels: the reader performs GET RESPONSE and
    ///   answers `6Cxx` itself (CCID 1.1 §3.2.2, §7.3, T=0 case 4 and case 2 sequences; §5.1
    ///   `bClassGetResponse`; the mapping is ISO/IEC 7816-3:2006 §12.2.3 case 2S.3, §12.2.5 case
    ///   4S.3, §12.2.6 case 2E.2). That is shown for T=0 only: for a T=1 card the APDU is carried
    ///   unchanged (7816-3:2006 §12.3), the standards do not say the reader resolves `61xx` or
    ///   `6Cxx` there, and ISO/IEC 7816-4:2005 §5.1.3 leaves them to the application.
    /// * Short level: `max_command` is the short APDU maximum (261) limited by
    ///   [`max_data_per_message`](Self::max_data_per_message), because a short level command is
    ///   one `XfrBlock` (CCID 1.1 §6.1.4); `max_response` is 258 limited the same way, because a
    ///   short level answer is one `DataBlock`.
    /// * Extended level: `extended` is true and `max_command` is 65 544 whatever
    ///   `dwMaxCCIDMessageLength` is, because a command larger than one message goes out in
    ///   several `XfrBlock`s with the `wLevelParameter` values of CCID 1.1 §6.1.4 (the response
    ///   comes back the same way, §6.2.1), so `max_response` is 65 538.
    /// * TPDU level: the extended limits, because T=1 carries the APDU unchanged in chained
    ///   blocks (ISO/IEC 7816-3:2006 §12.3), and `reader_resolves` is false: the reader only
    ///   transports blocks (CCID 1.1 §3.2.1), so `61xx` and `6Cxx` reach the host.
    #[must_use]
    pub fn capabilities(&self) -> Capabilities {
        let room = self.max_data_per_message();
        match self.level {
            ApduLevel::Short => Capabilities::SHORT_APDU
                .with_max_command(SHORT_MAX_COMMAND.min(room))
                .with_max_response(SHORT_MAX_RESPONSE.min(room))
                .with_reader_resolves(true),
            ApduLevel::Extended => Capabilities::EXTENDED_APDU.with_reader_resolves(true),
            ApduLevel::Tpdu => Capabilities::EXTENDED_APDU,
        }
    }
}

/// The interface [`ReaderInfo`] reads: the first CCID one, or with `iccd_bulk` the first ICCD
/// bulk one.
fn choose_interface<'a>(
    cfg: &Configuration<'a>,
    iccd_bulk: bool,
) -> Result<InterfaceView<'a>, SetupError> {
    let mut iccd: Option<SmartCardKind> = None;
    for view in cfg.interfaces() {
        let view = view.map_err(SetupError::Descriptor)?;
        let Some(class) = classify(&view) else {
            continue;
        };
        if iccd_bulk {
            if class.kind == SmartCardKind::IccdBulk {
                return Ok(view);
            }
            continue;
        }
        match class.kind {
            SmartCardKind::Ccid => return Ok(view),
            // Protocol 00h with fewer than two endpoints: CCID by intent, and the endpoint check
            // says what is wrong with it.
            SmartCardKind::Unknown if view.interface.protocol() == 0 => return Ok(view),
            SmartCardKind::Unknown => {}
            other => iccd = iccd.or(Some(other)),
        }
    }
    if iccd_bulk {
        return Err(SetupError::NoIccdInterface);
    }
    Err(iccd.map_or(SetupError::NoCcidInterface, SetupError::IccdInterface))
}
