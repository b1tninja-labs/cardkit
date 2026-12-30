//! ICCD over bulk transfers. ICCD 1.0 §6.1.
//!
//! The messages are the CCID ones, limited to `IccPowerOn`, `IccPowerOff` and `XfrBlock`
//! (ICCD 1.0 §6.1, Table 6.1-1), with the same chaining values at extended APDU level (§6.1.1.3),
//! so this is a narrow face over [`Reader`].

use crate::proto::{Interrupt, PowerSelect, message_type};
use apdu_exchange::{Capabilities, Transmit};

use crate::{Error, Reader, ReaderInfo, SlotReport, UsbBulk, UsbInterrupt};

/// What a `RDR_to_PC_NotifySlotChange` of an ICCD says: whether it is virtually present, and
/// whether that changed. ICCD 1.0 §6.3.1, Table 6.3-1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct IccdPresence {
    /// Bit 0 of `bmSlotIccState`: the USB-ICC is present.
    pub present: bool,
    /// Bit 1: the presence changed since the last `NotifySlotChange`.
    pub changed: bool,
}

/// Reads the one slot of an ICCD out of an Interrupt-IN message. ICCD 1.0 §6.3.1 defines
/// `NotifySlotChange` only, so CCID's `HardwareError` is an unknown message here. The bits above
/// the two, which the device shall set to zero, are ignored.
pub(crate) fn presence(message: &Interrupt<'_>) -> Result<IccdPresence, crate::proto::Error> {
    match message {
        Interrupt::NotifySlotChange(state) => Ok(IccdPresence {
            present: state.present(0),
            changed: state.changed(0),
        }),
        Interrupt::HardwareError { .. } => Err(crate::proto::Error::UnknownMessageType(
            message_type::RDR_TO_PC_HARDWARE_ERROR,
        )),
    }
}

/// An ICCD behind a [`UsbBulk`] pipe. Build the [`ReaderInfo`] with
/// [`ReaderInfo::from_iccd_bulk_configuration`].
///
/// ICCD 1.0 §6.1.1: once the device is configured the host shall send `IccPowerOff` to bring it to
/// its initial state, and a `IccPowerOn` in any other state is answered by a STALL. The crate
/// sends neither on its own: call [`power_off`](Self::power_off) before
/// [`power_on`](Self::power_on).
#[derive(Debug)]
pub struct IccdReader<'b, U> {
    reader: Reader<'b, U>,
}

impl<'b, U: UsbBulk> IccdReader<'b, U> {
    /// An ICCD on its only slot. `scratch` is as for [`Reader::new`].
    pub fn new(usb: U, info: ReaderInfo, scratch: &'b mut [u8]) -> Self {
        Self {
            reader: Reader::new(usb, info, scratch),
        }
    }

    /// What the descriptor said about this device.
    #[must_use]
    pub fn info(&self) -> &ReaderInfo {
        self.reader.info()
    }

    /// Borrows the backend.
    pub fn usb(&mut self) -> &mut U {
        self.reader.usb()
    }

    /// Sets the bound on time extensions per command; see
    /// [`Reader::set_max_time_extensions`].
    pub fn set_max_time_extensions(&mut self, limit: u32) {
        self.reader.set_max_time_extensions(limit);
    }

    /// `PC_to_RDR_IccPowerOn` with the byte at offset 7 set to 01h, the value ICCD 1.0 §6.1.1.1
    /// (Table 6.1-2) requires; copies the ATR into `atr` and returns its length.
    ///
    /// # Errors
    ///
    /// As [`Reader::power_on`].
    pub fn power_on(&mut self, atr: &mut [u8]) -> Result<usize, Error<U::Error>> {
        // CCID's "5 volts" is the same byte as ICCD's fixed bReserved 01h
        self.reader.power_on(PowerSelect::V5_0, atr)
    }

    /// `PC_to_RDR_IccPowerOff`. ICCD 1.0 §6.1.1.2.
    ///
    /// # Errors
    ///
    /// As [`Reader::power_off`].
    pub fn power_off(&mut self) -> Result<SlotReport, Error<U::Error>> {
        self.reader.power_off()
    }
}

impl<U: UsbInterrupt> IccdReader<'_, U> {
    /// Reads one Interrupt-IN message: the virtual insertion or removal of the ICC, or `None`
    /// when nothing arrived. The pipe is optional ([`ReaderInfo::interrupt_in`]). Nothing is
    /// remembered between calls. ICCD 1.0 §5.2.3, §6.3.
    ///
    /// # Errors
    ///
    /// [`Error::TransportLength`] for an overlong count, [`Error::Frame`] for a message that is
    /// not a whole `NotifySlotChange`; otherwise the backend's.
    pub fn poll_presence(&mut self) -> Result<Option<IccdPresence>, Error<U::Error>> {
        // the message is two bytes; the room is for a device that pads its packet
        let mut buf = [0u8; 64];
        let Some(message) = self.reader.read_interrupt(&mut buf)? else {
            return Ok(None);
        };
        presence(&message).map(Some).map_err(Error::Frame)
    }
}

impl<U: UsbBulk> Transmit for IccdReader<'_, U> {
    type Error = Error<U::Error>;

    /// The reader's limits, with `reader_resolves` false: there is no reader between the host and
    /// the card, and ICCD 1.0 does not say the device follows `61xx` or `6Cxx` itself. That
    /// reading is this crate's.
    fn capabilities(&self) -> Capabilities {
        self.reader
            .info()
            .capabilities()
            .with_reader_resolves(false)
    }

    fn transmit(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        self.reader.transmit(command, response)
    }
}
