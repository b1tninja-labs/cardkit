//! ICCD over bulk transfers. ICCD 1.0 §6.1.
//!
//! The messages are the CCID ones, limited to `IccPowerOn`, `IccPowerOff` and `XfrBlock`
//! (ICCD 1.0 §6.1, Table 6.1-1), with the same chaining values at extended APDU level (§6.1.1.3),
//! so this is a narrow face over [`Reader`].

use apdu_exchange::{Capabilities, Transmit};
use ccid_proto::PowerSelect;

use crate::{Error, Reader, ReaderInfo, SlotReport, UsbBulk};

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

impl<U: UsbBulk> Transmit for IccdReader<'_, U> {
    type Error = Error<U::Error>;

    /// The reader's limits, but `reader_resolves` false: there is no reader between the host and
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
