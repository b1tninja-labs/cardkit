//! The class-specific ABORT request on the control pipe.
//!
//! It is not a bulk message, but `PC_to_RDR_Abort` depends on its `wValue` encoding: the
//! host sends the control request first and then the Bulk-OUT Abort, both with the same
//! `bSlot` and `bSeq`.

/// `bmRequestType` of the ABORT request: 00100001b, class request to an interface.
///
/// Source: CCID 1.1 §5.3.1.
pub const ABORT_BM_REQUEST_TYPE: u8 = 0x21;

/// `bRequest` of the ABORT request.
///
/// Source: CCID 1.1 §5.3.1.
pub const ABORT_B_REQUEST: u8 = 0x01;

/// `wValue` of the ABORT request: `bSeq` in the high byte and `bSlot` in the low byte.
///
/// Source: CCID 1.1 §5.3.1, where the table prints "bSeq, bSlot".
#[must_use]
pub fn abort_request_wvalue(slot: u8, seq: u8) -> u16 {
    u16::from_le_bytes([slot, seq])
}

/// The 8 byte setup packet of the ABORT request for `interface`: `bmRequestType`,
/// `bRequest`, `wValue`, `wIndex` (the interface) and `wLength` of 0000h, little endian.
///
/// Source: CCID 1.1 §5.3.1.
#[must_use]
pub fn abort_request_setup(slot: u8, seq: u8, interface: u16) -> [u8; 8] {
    let v = abort_request_wvalue(slot, seq).to_le_bytes();
    let i = interface.to_le_bytes();
    [
        ABORT_BM_REQUEST_TYPE,
        ABORT_B_REQUEST,
        v[0],
        v[1],
        i[0],
        i[1],
        0,
        0,
    ]
}
