//! The USB pipes this crate needs, as traits the caller implements.

/// The two bulk pipes of a CCID interface (and nothing else).
///
/// A backend (libusb, `WinUSB`, a test script) implements this for one claimed CCID interface. The
/// crate never learns an endpoint address: the backend picks them, usually from
/// [`ReaderInfo`](crate::ReaderInfo), which is parsed from the configuration descriptor before the
/// backend is built.
///
/// # The contract
///
/// Source: CCID 1.1 §3.1.3 (bulk pipes, one ending response per command, a Zero Length Packet
/// after a Bulk-IN message that is a multiple of the maximum packet size) and §6.2.7 (a short
/// packet or a ZLP ends an interrupted response).
///
/// * **Transfer, not packet.** One call is one USB transfer. The implementor owns
///   `wMaxPacketSize`: it splits an outgoing transfer into packets and, on the way in, reads
///   packets until a short packet (shorter than `wMaxPacketSize`) ends the transfer. This crate
///   never sees a packet boundary.
/// * **Short packet and ZLP.** A Bulk-IN transfer ends at the first packet shorter than
///   `wMaxPacketSize`; a zero-length packet is a short packet. A CCID message whose length is an
///   exact multiple of `wMaxPacketSize` is followed by a ZLP (CCID 1.1 §3.1.3), so the
///   implementor should consume that ZLP as the end of the same transfer and return the message
///   bytes only. If it hands a lone ZLP over as a transfer of length 0, [`Reader`](crate::Reader)
///   skips ONE such transfer before a message and fails on a second.
/// * **Interrupted responses.** A message that ends before `10 + dwLength` bytes is an
///   "interrupted" partial response; [`Reader`](crate::Reader) reports it as
///   [`Error::Interrupted`](crate::Error::Interrupted). The implementor returns the bytes it
///   received and does not try to complete the message.
/// * **Bulk-OUT.** Nothing in CCID 1.1 asks the host for a ZLP after a Bulk-OUT message (the
///   message carries its own `dwLength`), and USB 2.0 §5.8.3 only says when a bulk transfer is
///   complete (the amount expected, a short packet or a ZLP); it does not oblige the host to add
///   a ZLP. Whether the backend terminates an OUT transfer that is
///   a multiple of the packet size with a ZLP is its decision.
/// * **Overflow.** `bulk_in` must never write more than `buf.len()` bytes. A transfer larger
///   than `buf` is the implementor's error (return `Err`); a returned length above `buf.len()`
///   is reported as [`Error::TransportLength`](crate::Error::TransportLength).
/// * **Timeouts and errors** are the implementor's own: any `Err(Self::Error)` is carried
///   through [`Error::Transport`](crate::Error::Transport) unchanged.
pub trait UsbBulk {
    /// The backend's own error type.
    type Error;

    /// Sends one Bulk-OUT transfer containing exactly `data` (one complete CCID message,
    /// CCID 1.1 §6.1).
    ///
    /// # Errors
    ///
    /// Whatever the backend reports.
    fn bulk_out(&mut self, data: &[u8]) -> Result<(), Self::Error>;

    /// Receives one Bulk-IN transfer into `buf` and returns its length in bytes (CCID 1.1
    /// §3.1.3, §6.2). See the trait documentation for short packets, ZLPs and overflow.
    ///
    /// # Errors
    ///
    /// Whatever the backend reports, including a transfer that does not fit `buf`.
    fn bulk_in(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error>;
}

/// An optional backend capability: the Interrupt-IN pipe.
///
/// Source: CCID 1.1 §3.1.2 and §5.2.3 (`NotifySlotChange` and `HardwareError` messages).
pub trait UsbInterrupt: UsbBulk {
    /// Reads one Interrupt-IN transfer into `buf`: `Ok(Some(n))` with its length, or `Ok(None)`
    /// when nothing arrived within the backend's own timeout.
    ///
    /// # Errors
    ///
    /// Whatever the backend reports.
    fn interrupt_in(&mut self, buf: &mut [u8]) -> Result<Option<usize>, Self::Error>;
}

/// An optional backend capability: the class-specific ABORT request on the control pipe.
///
/// Source: CCID 1.1 §5.3.1.
pub trait UsbControl: UsbBulk {
    /// Sends the 8 byte setup packet `setup` on the default pipe, with no data stage
    /// (`wLength` is 0000h for ABORT, CCID 1.1 §5.3.1).
    ///
    /// The packet is `bmRequestType`, `bRequest`, `wValue`, `wIndex`, `wLength`, the last three
    /// little endian, exactly as `crate::proto::abort_request_setup` builds it.
    ///
    /// # Errors
    ///
    /// Whatever the backend reports.
    fn control_out_no_data(&mut self, setup: [u8; 8]) -> Result<(), Self::Error>;
}

/// An optional backend capability: control transfers with a data stage toward the host, for the
/// class-specific `GET_CLOCK_FREQUENCIES` and `GET_DATA_RATES` requests.
///
/// Source: CCID 1.1 §5.3.2, §5.3.3 (both are control-IN requests on the default pipe, `bmRequestType`
/// 10100001b). Kept apart from [`UsbControl`] so that a backend written for ABORT only stays valid.
pub trait UsbControlIn: UsbBulk {
    /// Sends the 8 byte setup packet `setup` on the default pipe and reads its data stage into
    /// `buf`, returning the number of bytes the device sent.
    ///
    /// The packet is `bmRequestType`, `bRequest`, `wValue`, `wIndex`, `wLength`, the last three
    /// little endian. `wLength` is the number of bytes the host asks for and never exceeds
    /// `buf.len()`. A device may send fewer bytes (USB 2.0 §9.3.5 leaves that to the device);
    /// the backend returns what arrived. A returned count above `buf.len()` is reported as
    /// [`Error::TransportLength`](crate::Error::TransportLength).
    ///
    /// # Errors
    ///
    /// Whatever the backend reports (a stalled request included).
    fn control_in(&mut self, setup: [u8; 8], buf: &mut [u8]) -> Result<usize, Self::Error>;
}

/// The default control pipe of an ICCD that does its data transfer there (ICCD 1.0 §6.2, versions
/// A and B).
///
/// It is not a subtrait of [`UsbBulk`]: such a device has no bulk pipes (ICCD 1.0 §5.2, Table
/// 5.2-1). [`UsbControl`] and [`UsbControlIn`] cannot carry it, because `XFR_BLOCK` has a data
/// stage toward the device.
///
/// `setup` is `bmRequestType`, `bRequest`, `wValue`, `wIndex`, `wLength`, the last three little
/// endian. A STALL, which ICCD 1.0 uses for an invalid request or one not allowed in the current
/// state (§6.2.1.2, §6.2.1.3), is the implementor's `Err`.
pub trait UsbClassControl {
    /// The backend's own error type.
    type Error;

    /// Control-OUT: sends `setup` and then exactly `data` (`wLength` is `data.len()`).
    ///
    /// # Errors
    ///
    /// Whatever the backend reports.
    fn class_out(&mut self, setup: [u8; 8], data: &[u8]) -> Result<(), Self::Error>;

    /// Control-IN: sends `setup`, reads the data stage into `buf` (`wLength` is `buf.len()`) and
    /// returns how many bytes the device sent. It may send fewer.
    ///
    /// # Errors
    ///
    /// Whatever the backend reports.
    fn class_in(&mut self, setup: [u8; 8], buf: &mut [u8]) -> Result<usize, Self::Error>;

    /// Waits about `milliseconds` before the next poll. The crate does no I/O and has no clock;
    /// ICCD 1.0 §6.2.1.3 (Table 6.2-7) and Table 6.2-14 ask the host to pace its polls.
    fn wait_ms(&mut self, milliseconds: u32);
}

/// An optional backend capability of a control-transfer ICCD: its Interrupt-IN pipe, which only
/// version B may have. ICCD 1.0 §5.2 (Table 5.2-1), §6.3.
///
/// [`UsbInterrupt`] cannot carry it, being a subtrait of [`UsbBulk`].
pub trait UsbClassInterrupt: UsbClassControl {
    /// Reads one Interrupt-IN transfer into `buf`: `Ok(Some(n))` with its length, or `Ok(None)`
    /// when nothing arrived within the backend's own timeout.
    ///
    /// # Errors
    ///
    /// Whatever the backend reports.
    fn class_interrupt_in(&mut self, buf: &mut [u8]) -> Result<Option<usize>, Self::Error>;
}
