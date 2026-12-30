//! ICCD over control transfers, versions A and B. ICCD 1.0 §6.2.
//!
//! It uses the [`UsbClassControl`] pipe, and for version B optionally [`UsbClassInterrupt`],
//! whose one message is CCID's `NotifySlotChange`.

use core::fmt;

use crate::proto::Interrupt;
use apdu_exchange::{Capabilities, Transmit};
use usb_descriptors::{
    Configuration, Direction, ExchangeLevel, SmartCardKind, TransferType, classify,
};

use crate::iccd::presence;
use crate::{
    ApduLevel, EndpointInfo, IccdPresence, SetupError, UsbClassControl, UsbClassInterrupt,
};

/// The default bound on busy (version A) or polling (version B) answers per wait. The bound is
/// this crate's; ICCD 1.0 Table 6.2-7 leaves the time-out to the driver and says it should not be
/// less than 1 second, which 1000 polls of 10 ms exceed.
pub const DEFAULT_MAX_POLLS: u32 = 1000;

// bmRequestType: class request, interface recipient (ICCD 1.0 Tables 6.2-2 to 6.2-6, 6.2-9 to
// 6.2-13)
const REQUEST_OUT: u8 = 0x21;
const REQUEST_IN: u8 = 0xA1;
// bRequest (ICCD 1.0 Tables 6.2-1 and 6.2-8)
const ICC_POWER_ON: u8 = 0x62;
const ICC_POWER_OFF: u8 = 0x63;
const XFR_BLOCK: u8 = 0x65;
const DATA_BLOCK: u8 = 0x6F;
const GET_ICC_STATUS: u8 = 0xA0;
const SLOT_STATUS: u8 = 0x81;

// bLevelParameter (ICCD 1.0 §6.2.2.4; version A uses the same values, Figure 6.2-3)
const LEVEL_WHOLE: u8 = 0x00;
const LEVEL_BEGINS: u8 = 0x01;
const LEVEL_ENDS: u8 = 0x02;
const LEVEL_MIDDLE: u8 = 0x03;
const LEVEL_RESPONSE_WANTED: u8 = 0x10;

// StatusByte of version A (ICCD 1.0 Table 6.2-7)
const STATUS_BUSY_MASK: u8 = 0xF0;
const STATUS_BUSY: u8 = 0x40;
const STATUS_WHOLE: u8 = 0x10;
const STATUS_BEGINS: u8 = 0x11;
const STATUS_ENDS: u8 = 0x12;
const STATUS_MIDDLE: u8 = 0x13;
const STATUS_WORDS_ONLY: u8 = 0x20;
const STATUS_MUTE: u8 = 0x80;
/// The interval between two `GET_ICC_STATUS`: "should not be less than 10ms" (Table 6.2-7).
const POLL_INTERVAL_MS: u32 = 10;

// bResponseType of version B (ICCD 1.0 Table 6.2-14)
const TYPE_WHOLE: u8 = 0x00;
const TYPE_BEGINS: u8 = 0x01;
const TYPE_ENDS: u8 = 0x02;
const TYPE_MIDDLE: u8 = 0x03;
const TYPE_SEND_NEXT: u8 = 0x10;
const TYPE_STATUS: u8 = 0x40;
const TYPE_POLL: u8 = 0x80;

const SHORT_MAX_COMMAND: usize = 261;
const SHORT_MAX_RESPONSE: usize = 258;
/// Smallest `wLength` of `DATA_BLOCK` in version B (Table 6.2-12).
const MIN_MESSAGE: u32 = 4;

/// Which control-transfer protocol `bInterfaceProtocol` names. ICCD 1.0 §4.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IccdVersion {
    /// 01h.
    A,
    /// 02h.
    B,
}

/// A control-transfer ICCD as its configuration descriptor describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct IccdControlInfo {
    /// The protocol.
    pub version: IccdVersion,
    /// `bInterfaceNumber`, sent as `bInterface` in `wIndex`.
    pub interface_number: u8,
    /// The exchange level of `dwFeatures`. ICCD 1.0 §5.1.
    pub level: ApduLevel,
    /// `dwMaxCCIDMessageLength`: for control transfers the largest data stage, with no header
    /// (261 to 65544). ICCD 1.0 §5.1.
    pub max_message_length: u32,
    /// The Interrupt-IN endpoint of a version B device that has one; `None` for version A.
    /// ICCD 1.0 §5.2.3, Table 5.2-1.
    pub interrupt_in: Option<EndpointInfo>,
}

impl IccdControlInfo {
    /// Reads the first version A or B interface of `configuration`. The values ICCD 1.0 fixes
    /// are not checked (`usb_descriptors` has `iccd_violations` for that).
    ///
    /// # Errors
    ///
    /// [`SetupError::NoIccdInterface`], a framing error, no class descriptor, a character level
    /// ([`SetupError::UnsupportedExchangeLevel`]) or a `dwMaxCCIDMessageLength` under 4.
    pub fn from_configuration(configuration: &[u8]) -> Result<Self, SetupError> {
        let cfg = Configuration::parse(configuration).map_err(SetupError::Descriptor)?;
        for view in cfg.interfaces() {
            let view = view.map_err(SetupError::Descriptor)?;
            let version = match classify(&view).map(|c| c.kind) {
                Some(SmartCardKind::IccdControlA) => IccdVersion::A,
                Some(SmartCardKind::IccdControlB) => IccdVersion::B,
                _ => continue,
            };
            let descriptor = view
                .smart_card()
                .ok_or(SetupError::NoClassDescriptor)?
                .map_err(SetupError::Descriptor)?;
            let level = match descriptor.features().exchange_level() {
                ExchangeLevel::ShortApdu => ApduLevel::Short,
                ExchangeLevel::ShortAndExtendedApdu => ApduLevel::Extended,
                other => return Err(SetupError::UnsupportedExchangeLevel(other)),
            };
            let max_message_length = descriptor.max_message_length();
            if max_message_length < MIN_MESSAGE {
                return Err(SetupError::MaxMessageLengthTooSmall(max_message_length));
            }
            let mut interrupt_in = None;
            for endpoint in view.endpoints() {
                let e = endpoint.map_err(SetupError::Descriptor)?;
                if version == IccdVersion::B
                    && e.direction() == Direction::In
                    && e.transfer_type() == TransferType::Interrupt
                {
                    interrupt_in = Some(EndpointInfo::from_descriptor(&e));
                    break;
                }
            }
            return Ok(Self {
                interrupt_in,
                version,
                interface_number: view.interface.number(),
                level,
                max_message_length,
            });
        }
        Err(SetupError::NoIccdInterface)
    }

    /// `dwMaxCCIDMessageLength` limited to what `wLength` can say.
    fn room(self) -> usize {
        usize::from(u16::try_from(self.max_message_length).unwrap_or(u16::MAX))
    }
}

/// `bStatus` and `bError` of a version B `SLOT_STATUS`. ICCD 1.0 §6.2.2.6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IccdSlotStatus {
    /// `bStatus` (Table 6.2-15).
    pub status: u8,
    /// `bError` (Table 6.2-16).
    pub error: u8,
}

/// Why a control-transfer exchange failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IccdError<E> {
    /// The backend's own error, a STALL included.
    Transport(E),
    /// The backend reported more bytes than it was given room for.
    TransportLength {
        /// What it reported.
        reported: usize,
        /// The room.
        capacity: usize,
    },
    /// The command does not fit: at short level it must be one `XFR_BLOCK`.
    CommandTooLarge {
        /// The command's length.
        needed: usize,
        /// The limit.
        max: usize,
    },
    /// The answer does not fit the caller's buffer.
    ResponseTooLarge {
        /// Bytes needed so far.
        needed: usize,
        /// The buffer's length.
        capacity: usize,
    },
    /// The scratch buffer is shorter than the `wLength` the request needs.
    BufferTooSmall {
        /// The `wLength`.
        needed: usize,
        /// The scratch buffer's length.
        capacity: usize,
    },
    /// The data stage has a length the request does not allow (or a chain block is empty).
    DataStageLength(usize),
    /// Version A `StatusByte` 80h: the card is not responsive.
    CardMute,
    /// A version A `StatusByte` that does not fit the state of the exchange.
    UnexpectedStatusByte(u8),
    /// A version B `bResponseType` that does not fit the state of the exchange.
    UnexpectedResponseType(u8),
    /// Version B `bResponseType` 40h: the status and error of the failed request.
    CommandFailed {
        /// `bStatus`.
        status: u8,
        /// `bError`.
        error: u8,
    },
    /// More busy or polling answers than [`IccdControl::set_max_polls`] allows.
    PollLimit {
        /// The bound.
        limit: u32,
    },
    /// `SLOT_STATUS` and the Interrupt-IN pipe exist in version B only.
    NotInVersionA,
    /// The Interrupt-IN message is not a whole `NotifySlotChange`. ICCD 1.0 §6.3.1.
    Interrupt(crate::proto::Error),
}

impl<E: fmt::Display> fmt::Display for IccdError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "transport error: {e}"),
            Self::TransportLength { reported, capacity } => write!(
                f,
                "transport reported {reported} bytes into a {capacity}-byte buffer"
            ),
            Self::CommandTooLarge { needed, max } => {
                write!(f, "command of {needed} bytes, at most {max}")
            }
            Self::ResponseTooLarge { needed, capacity } => {
                write!(f, "response of {needed} bytes, buffer of {capacity}")
            }
            Self::BufferTooSmall { needed, capacity } => {
                write!(f, "scratch buffer of {capacity} bytes, {needed} needed")
            }
            Self::DataStageLength(n) => write!(f, "data stage of {n} bytes"),
            Self::CardMute => f.write_str("the card is not responsive"),
            Self::UnexpectedStatusByte(s) => write!(f, "unexpected StatusByte {s:02X}h"),
            Self::UnexpectedResponseType(t) => write!(f, "unexpected bResponseType {t:02X}h"),
            Self::CommandFailed { status, error } => {
                write!(f, "failed: bStatus {status:02X}h, bError {error:02X}h")
            }
            Self::PollLimit { limit } => write!(f, "still busy after {limit} polls"),
            Self::NotInVersionA => f.write_str("version A has no such request or pipe"),
            Self::Interrupt(e) => write!(f, "malformed Interrupt-IN message: {e}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> core::error::Error for IccdError<E> {}

/// An ICCD that exchanges data over the default control pipe.
///
/// ICCD 1.0 §6.2.1.3, §6.2.2.3: once the device is configured the host shall send
/// `ICC_POWER_OFF` to bring it to its initial state, and a request the state does not allow is
/// answered by a STALL. The crate sends none on its own: call [`power_off`](Self::power_off)
/// before [`power_on`](Self::power_on).
///
/// `scratch` holds one data stage; `dwMaxCCIDMessageLength` plus one byte (at most 65535) always
/// suffices.
#[derive(Debug)]
pub struct IccdControl<'b, U> {
    usb: U,
    info: IccdControlInfo,
    scratch: &'b mut [u8],
    max_polls: u32,
}

impl<'b, U: UsbClassControl> IccdControl<'b, U> {
    /// An ICCD with [`DEFAULT_MAX_POLLS`].
    pub fn new(usb: U, info: IccdControlInfo, scratch: &'b mut [u8]) -> Self {
        Self {
            usb,
            info,
            scratch,
            max_polls: DEFAULT_MAX_POLLS,
        }
    }

    /// What the descriptor said.
    #[must_use]
    pub fn info(&self) -> &IccdControlInfo {
        &self.info
    }

    /// Borrows the backend.
    pub fn usb(&mut self) -> &mut U {
        &mut self.usb
    }

    /// Sets how many busy or polling answers one wait accepts.
    pub fn set_max_polls(&mut self, limit: u32) {
        self.max_polls = limit;
    }

    /// `ICC_POWER_ON`: copies the ATR into `atr` and returns its length. Version A reads it in
    /// the data stage of the request (Table 6.2-2); version B sends bReserved 01h (Table 6.2-9)
    /// and reads it with `DATA_BLOCK`.
    ///
    /// # Errors
    ///
    /// See [`IccdError`].
    pub fn power_on(&mut self, atr: &mut [u8]) -> Result<usize, IccdError<U::Error>> {
        let len = match self.info.version {
            IccdVersion::A => {
                let n = self.read(ICC_POWER_ON, self.info.room())?;
                if n == 0 {
                    return Err(IccdError::DataStageLength(0));
                }
                return self.copy_out(0, n, atr, 0);
            }
            IccdVersion::B => {
                self.write(ICC_POWER_ON, 0x0001, &[])?;
                let (kind, len) = self.data_block()?;
                if kind != TYPE_WHOLE {
                    return Err(IccdError::UnexpectedResponseType(kind));
                }
                len
            }
        };
        self.copy_out(1, len, atr, 0)
    }

    /// `ICC_POWER_OFF`: no data stage (Tables 6.2-3, 6.2-10).
    ///
    /// # Errors
    ///
    /// See [`IccdError`].
    pub fn power_off(&mut self) -> Result<(), IccdError<U::Error>> {
        self.write(ICC_POWER_OFF, 0, &[])
    }

    /// Version B `SLOT_STATUS`: `bStatus` and `bError` of the three byte data stage (Table
    /// 6.2-13).
    ///
    /// # Errors
    ///
    /// [`IccdError::NotInVersionA`] for a version A device (nothing is sent).
    pub fn slot_status(&mut self) -> Result<IccdSlotStatus, IccdError<U::Error>> {
        if self.info.version == IccdVersion::A {
            return Err(IccdError::NotInVersionA);
        }
        let n = self.read(SLOT_STATUS, 3)?;
        if n != 3 {
            return Err(IccdError::DataStageLength(n));
        }
        Ok(IccdSlotStatus {
            status: self.scratch[0],
            error: self.scratch[1],
        })
    }

    fn setup(&self, direction: u8, request: u8, value: u16, length: u16) -> [u8; 8] {
        let [vl, vh] = value.to_le_bytes();
        let [ll, lh] = length.to_le_bytes();
        [
            direction,
            request,
            vl,
            vh,
            self.info.interface_number,
            0,
            ll,
            lh,
        ]
    }

    fn write(&mut self, request: u8, value: u16, data: &[u8]) -> Result<(), IccdError<U::Error>> {
        // callers limit data to room(), which fits u16
        let length = u16::try_from(data.len()).unwrap_or(u16::MAX);
        let setup = self.setup(REQUEST_OUT, request, value, length);
        self.usb
            .class_out(setup, data)
            .map_err(IccdError::Transport)
    }

    /// Control-IN of `wlength` bytes into the start of the scratch buffer.
    fn read(&mut self, request: u8, wlength: usize) -> Result<usize, IccdError<U::Error>> {
        let capacity = self.scratch.len();
        let too_small = IccdError::BufferTooSmall {
            needed: wlength,
            capacity,
        };
        // every caller's wlength is at most 65535
        let length = u16::try_from(wlength).unwrap_or(u16::MAX);
        let setup = self.setup(REQUEST_IN, request, 0, length);
        let buf = self.scratch.get_mut(..wlength).ok_or(too_small)?;
        let n = self
            .usb
            .class_in(setup, buf)
            .map_err(IccdError::Transport)?;
        if n > wlength {
            return Err(IccdError::TransportLength {
                reported: n,
                capacity: wlength,
            });
        }
        Ok(n)
    }

    fn copy_out(
        &self,
        from: usize,
        len: usize,
        out: &mut [u8],
        at: usize,
    ) -> Result<usize, IccdError<U::Error>> {
        let end = at + len;
        if end > out.len() {
            return Err(IccdError::ResponseTooLarge {
                needed: end,
                capacity: out.len(),
            });
        }
        out[at..end].copy_from_slice(&self.scratch[from..from + len]);
        Ok(end)
    }

    /// Version A: `GET_ICC_STATUS` until the answer is not busy (4xh). Table 6.2-7.
    fn wait_ready(&mut self) -> Result<u8, IccdError<U::Error>> {
        let mut polls = 0;
        loop {
            let n = self.read(GET_ICC_STATUS, 1)?;
            if n != 1 {
                return Err(IccdError::DataStageLength(n));
            }
            let status = self.scratch[0];
            if status & STATUS_BUSY_MASK == STATUS_BUSY {
                self.count_poll(&mut polls)?;
                self.usb.wait_ms(POLL_INTERVAL_MS);
            } else if status == STATUS_MUTE {
                return Err(IccdError::CardMute);
            } else {
                return Ok(status);
            }
        }
    }

    fn count_poll(&self, polls: &mut u32) -> Result<(), IccdError<U::Error>> {
        if *polls >= self.max_polls {
            return Err(IccdError::PollLimit {
                limit: self.max_polls,
            });
        }
        *polls += 1;
        Ok(())
    }

    /// Version B: `DATA_BLOCK`, following polling requests and turning a status answer into an
    /// error. Returns `bResponseType` and the length of `abData`, which starts at offset 1 of the
    /// scratch buffer. Table 6.2-14.
    fn data_block(&mut self) -> Result<(u8, usize), IccdError<U::Error>> {
        // "Length of data + 1", and at least 4 (Table 6.2-12)
        let wlength = (self.info.room() + 1).min(usize::from(u16::MAX)).max(4);
        let mut polls = 0;
        loop {
            let n = self.read(DATA_BLOCK, wlength)?;
            if n == 0 {
                return Err(IccdError::DataStageLength(0));
            }
            match self.scratch[0] {
                TYPE_POLL => {
                    if n != 3 {
                        return Err(IccdError::DataStageLength(n));
                    }
                    self.count_poll(&mut polls)?;
                    // wDelayTime, in units of 10 ms, little endian (§1.3); 0 is the host's choice
                    let delay = u16::from_le_bytes([self.scratch[1], self.scratch[2]]);
                    self.usb.wait_ms(u32::from(delay.max(1)) * POLL_INTERVAL_MS);
                }
                TYPE_STATUS => {
                    // bStatus, bError, bReserved
                    if n < 3 {
                        return Err(IccdError::DataStageLength(n));
                    }
                    return Err(IccdError::CommandFailed {
                        status: self.scratch[1],
                        error: self.scratch[2],
                    });
                }
                kind => return Ok((kind, n - 1)),
            }
        }
    }

    fn xfr_block(&mut self, level: u8, data: &[u8]) -> Result<(), IccdError<U::Error>> {
        // bLevelParameter is the high byte of wValue, the reserved byte the low one (Table 6.2-11)
        self.write(XFR_BLOCK, u16::from(level) << 8, data)
    }

    /// The command in as many `XFR_BLOCK`s as `dwMaxCCIDMessageLength` needs, each but the last
    /// acknowledged: version A by `StatusByte` 11h or 13h (Table 6.2-7), version B by
    /// `bResponseType` 10h with no data.
    fn send_command(&mut self, command: &[u8]) -> Result<(), IccdError<U::Error>> {
        let room = self.info.room();
        if self.info.level == ApduLevel::Short && command.len() > room {
            return Err(IccdError::CommandTooLarge {
                needed: command.len(),
                max: room,
            });
        }
        let mut sent = 0;
        loop {
            let take = (command.len() - sent).min(room);
            let first = sent == 0;
            let last = sent + take == command.len();
            let level = match (first, last) {
                (true, true) => LEVEL_WHOLE,
                (true, false) => LEVEL_BEGINS,
                (false, false) => LEVEL_MIDDLE,
                (false, true) => LEVEL_ENDS,
            };
            self.xfr_block(level, &command[sent..sent + take])?;
            sent += take;
            if last {
                return Ok(());
            }
            match self.info.version {
                IccdVersion::A => {
                    let expected = if first { STATUS_BEGINS } else { STATUS_MIDDLE };
                    let status = self.wait_ready()?;
                    if status != expected {
                        return Err(IccdError::UnexpectedStatusByte(status));
                    }
                }
                IccdVersion::B => {
                    let (kind, len) = self.data_block()?;
                    if kind != TYPE_SEND_NEXT || len != 0 {
                        return Err(IccdError::UnexpectedResponseType(kind));
                    }
                }
            }
        }
    }

    /// Version A: the `StatusByte` says what the next `DATA_BLOCK` carries. §6.2.1.3, Figure
    /// 6.2-3.
    fn receive_a(&mut self, response: &mut [u8]) -> Result<usize, IccdError<U::Error>> {
        let mut got = 0;
        let mut continuing = false;
        loop {
            let status = self.wait_ready()?;
            let (wlength, last) = match (continuing, status) {
                // "either 2, Le or dwMaxCCIDMessageLength" (Table 6.2-5)
                (false, STATUS_WORDS_ONLY) => (2, true),
                (false, STATUS_WHOLE) | (true, STATUS_ENDS) => (self.info.room(), true),
                (false, STATUS_BEGINS) | (true, STATUS_MIDDLE) => (self.info.room(), false),
                _ => return Err(IccdError::UnexpectedStatusByte(status)),
            };
            let n = self.read(DATA_BLOCK, wlength)?;
            if n == 0 || (status == STATUS_WORDS_ONLY && n != 2) {
                return Err(IccdError::DataStageLength(n));
            }
            got = self.copy_out(0, n, response, got)?;
            if last {
                return Ok(got);
            }
            continuing = true;
        }
    }

    /// Version B: `bResponseType` chains the answer and `XFR_BLOCK` 10h asks for each next part,
    /// the last one included (Figure 6.2-4: the only way out of "response APDU partially sent").
    /// Table 6.2-14, §6.2.2.4, §6.2.2.5.
    fn receive_b(&mut self, response: &mut [u8]) -> Result<usize, IccdError<U::Error>> {
        let mut got = 0;
        let mut continuing = false;
        loop {
            let (kind, len) = self.data_block()?;
            let last = match (continuing, kind) {
                (false, TYPE_WHOLE) | (true, TYPE_ENDS) => true,
                (false, TYPE_BEGINS) | (true, TYPE_MIDDLE) => false,
                _ => return Err(IccdError::UnexpectedResponseType(kind)),
            };
            if !last && len == 0 {
                return Err(IccdError::DataStageLength(1));
            }
            got = self.copy_out(1, len, response, got)?;
            if last {
                return Ok(got);
            }
            continuing = true;
            self.xfr_block(LEVEL_RESPONSE_WANTED, &[])?;
        }
    }
}

impl<U: UsbClassInterrupt> IccdControl<'_, U> {
    /// Version B: reads one Interrupt-IN message, the virtual insertion or removal of the ICC,
    /// or `None` when nothing arrived. The pipe is optional
    /// ([`IccdControlInfo::interrupt_in`]). Nothing is remembered between calls. ICCD 1.0
    /// §5.2.3, §6.3.
    ///
    /// # Errors
    ///
    /// [`IccdError::NotInVersionA`] for a version A device (nothing is read),
    /// [`IccdError::TransportLength`] for an overlong count, [`IccdError::Interrupt`] for a
    /// message that is not a whole `NotifySlotChange`; otherwise the backend's.
    pub fn poll_presence(&mut self) -> Result<Option<IccdPresence>, IccdError<U::Error>> {
        if self.info.version == IccdVersion::A {
            return Err(IccdError::NotInVersionA);
        }
        // the message is two bytes; the room is for a device that pads its packet
        let mut buf = [0u8; 64];
        let Some(n) = self
            .usb
            .class_interrupt_in(&mut buf)
            .map_err(IccdError::Transport)?
        else {
            return Ok(None);
        };
        let bytes = buf.get(..n).ok_or(IccdError::TransportLength {
            reported: n,
            capacity: buf.len(),
        })?;
        Interrupt::parse(bytes)
            .and_then(|message| presence(&message))
            .map(Some)
            .map_err(IccdError::Interrupt)
    }
}

impl<U: UsbClassControl> Transmit for IccdControl<'_, U> {
    type Error = IccdError<U::Error>;

    /// `reader_resolves` is false: ICCD 1.0 does not say the device follows `61xx` or `6Cxx`
    /// itself (this crate's reading).
    fn capabilities(&self) -> Capabilities {
        match self.info.level {
            ApduLevel::Short => Capabilities::SHORT_APDU
                .with_max_command(SHORT_MAX_COMMAND.min(self.info.room()))
                .with_max_response(SHORT_MAX_RESPONSE),
            // `from_configuration` builds no TPDU level
            ApduLevel::Extended | ApduLevel::Tpdu => Capabilities::EXTENDED_APDU,
        }
    }

    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        self.send_command(command)?;
        match self.info.version {
            IccdVersion::A => self.receive_a(response),
            IccdVersion::B => self.receive_b(response),
        }
    }
}
