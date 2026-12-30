//! Header, framing, status and control-pipe facts.

use ccid_usb::proto::{
    Command, CommandStatus, Error, ErrorKind, HEADER_LEN, Header, IccStatus, Limits, Response,
    SlotError, SlotStatus, abort_request_setup, abort_request_wvalue, bulk_frame_len,
};

fn lim() -> Limits {
    Limits::default()
}

// constructed: slot and seq are distinct values so that a swap shows.
#[test]
fn header_offsets() {
    let h = Header {
        message_type: 0x6F,
        dw_length: 0x0403_0201,
        slot: 0xA5,
        seq: 0x5A,
        specific: [7, 8, 9],
    };
    let wire = h.encode();
    assert_eq!(HEADER_LEN, 10);
    // dwLength little endian at 1..=4, slot at 5, seq at 6
    assert_eq!(wire, [0x6F, 0x01, 0x02, 0x03, 0x04, 0xA5, 0x5A, 7, 8, 9]);
    assert_eq!(Header::parse(&wire).unwrap(), h);
    assert_eq!(
        Header::parse(&wire[..9]),
        Err(Error::Truncated {
            needed: 10,
            have: 9
        })
    );
}

// constructed: reassembly helper, dwLength excludes the header.
#[test]
fn frame_length_from_header() {
    let h = [0x6F, 0x05, 0x01, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(bulk_frame_len(&h), Ok(10 + 261));
    let h = [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(bulk_frame_len(&h), Ok(10));
    assert_eq!(
        bulk_frame_len(&h[..4]),
        Err(Error::Truncated {
            needed: 10,
            have: 4
        })
    );
    let mut bad = h;
    bad[0] = 0x66;
    assert_eq!(bulk_frame_len(&bad), Err(Error::UnknownMessageType(0x66)));
    bad[0] = 0x50;
    assert_eq!(bulk_frame_len(&bad), Err(Error::WrongDirection(0x50)));
}

// constructed: the type sets are disjoint, so a stray byte is an error, never a message.
#[test]
fn direction_is_enforced() {
    let cmd_bytes = [0x65, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let rsp_bytes = [0x81, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        Response::parse(&cmd_bytes, &lim()),
        Err(Error::WrongDirection(0x65))
    );
    assert_eq!(
        Command::parse(&rsp_bytes, &lim()),
        Err(Error::WrongDirection(0x81))
    );
    assert_eq!(
        Command::parse(&[0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0], &lim()),
        Err(Error::UnknownMessageType(0x60))
    );
    // 70h sits between the two bulk-out ranges and is not a message
    assert_eq!(
        Command::parse(&[0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0], &lim()),
        Err(Error::UnknownMessageType(0x70))
    );
    // interrupt types are not bulk messages
    assert_eq!(
        Command::parse(&[0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0], &lim()),
        Err(Error::WrongDirection(0x50))
    );
}

// constructed: dwLength limit, configurable (dwMaxCCIDMessageLength - 10).
#[test]
fn too_long_uses_the_configured_limit() {
    let limits = Limits {
        max_message_len: 271,
        strict_rfu: false,
    };
    // XfrBlock claiming 262 data bytes: over 271 - 10 = 261
    let mut b = vec![0x6F, 0x06, 0x01, 0, 0, 0, 0, 0, 0, 0];
    b.extend(std::iter::repeat_n(0u8, 262));
    assert_eq!(
        Command::parse(&b, &limits),
        Err(Error::TooLong {
            dw_length: 262,
            limit: 261
        })
    );
    // the default limit accepts it
    assert!(Command::parse(&b, &lim()).is_ok());
    // a header alone is enough to report TooLong; 4 GiB does not need a buffer
    let huge = [0x6F, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0];
    assert!(matches!(
        Command::parse(&huge, &lim()),
        Err(Error::TooLong { .. })
    ));
}

// constructed: RFU bytes are ignored by default and rejected under strict_rfu.
#[test]
fn strict_rfu() {
    let strict = Limits {
        strict_rfu: true,
        ..Limits::default()
    };
    // IccPowerOff with abRFU[1] (offset 8) set
    let b = [0x63, 0, 0, 0, 0, 0, 0, 0x00, 0x01, 0x00];
    assert!(Command::parse(&b, &lim()).is_ok());
    assert_eq!(
        Command::parse(&b, &strict),
        Err(Error::ReservedNonZero { offset: 8 })
    );
    // Escape response bRFU (offset 9)
    let r = [0x83, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
    assert!(Response::parse(&r, &lim()).is_ok());
    assert_eq!(
        Response::parse(&r, &strict),
        Err(Error::ReservedNonZero { offset: 9 })
    );
    // T0APDU bmChanges bits above 1 are RFU
    let t = [0x6A, 0, 0, 0, 0, 0, 0, 0x04, 0, 0];
    assert!(Command::parse(&t, &lim()).is_ok());
    assert_eq!(
        Command::parse(&t, &strict),
        Err(Error::ReservedNonZero { offset: 7 })
    );
}

// constructed: an encoder reports a short buffer rather than panicking or truncating.
#[test]
fn buffer_too_small() {
    let c = Command {
        slot: 0,
        seq: 0,
        body: ccid_usb::proto::CommandBody::Escape { data: &[1, 2, 3] },
    };
    let mut small = [0u8; 12];
    assert_eq!(
        c.encode_into(&mut small),
        Err(Error::BufferTooSmall { needed: 13 })
    );
    let mut empty = [0u8; 0];
    assert_eq!(
        c.encode_into(&mut empty),
        Err(Error::BufferTooSmall { needed: 13 })
    );
}

// from the spec: CCID 1.1 §6.2.6, Table 6.2-3. Bits 1-0 bmICCStatus, 5-2 bmRFU, 7-6
// bmCommandStatus. The byte values are derived from the bit positions.
#[test]
fn status_bit_positions() {
    let table = [
        (0x00u8, IccStatus::PresentActive, CommandStatus::Ok),
        (0x01, IccStatus::PresentInactive, CommandStatus::Ok),
        (0x02, IccStatus::NoIcc, CommandStatus::Ok),
        (0x03, IccStatus::Rfu, CommandStatus::Ok),
        (0x40, IccStatus::PresentActive, CommandStatus::Failed),
        (0x41, IccStatus::PresentInactive, CommandStatus::Failed),
        (0x42, IccStatus::NoIcc, CommandStatus::Failed),
        (0x80, IccStatus::PresentActive, CommandStatus::TimeExtension),
        (0xC0, IccStatus::PresentActive, CommandStatus::Rfu),
    ];
    for (b, icc, cmd) in table {
        let s = SlotStatus(b);
        assert_eq!(s.icc_status(), icc, "{b:#04x}");
        assert_eq!(s.command_status(), cmd, "{b:#04x}");
        assert_eq!(SlotStatus::new(icc, cmd), s, "{b:#04x}");
        assert_eq!(s.rfu_bits(), 0);
    }
    // the RFU bits sit between the two fields
    let s = SlotStatus(0b0011_1100);
    assert_eq!(s.rfu_bits(), 0x0F);
    assert_eq!(s.icc_status(), IccStatus::PresentActive);
    assert_eq!(s.command_status(), CommandStatus::Ok);
}

// every byte maps to an ErrorKind and back, losslessly.
#[test]
fn error_byte_round_trip() {
    for b in 0..=255u8 {
        let e = SlotError(b);
        assert_eq!(SlotError::from_kind(e.kind()), e, "{b:#04x}");
    }
}

// Table 6.2-2 ranges: 01h..=7Fh index, 81h..=C0h user defined, the rest reserved.
#[test]
fn error_ranges() {
    assert_eq!(SlotError(0x00).kind(), ErrorKind::CommandNotSupported);
    assert_eq!(SlotError(0x01).kind(), ErrorKind::BadParameterIndex(1));
    assert_eq!(SlotError(0x7F).kind(), ErrorKind::BadParameterIndex(0x7F));
    assert_eq!(SlotError(0x80).kind(), ErrorKind::Reserved(0x80));
    assert_eq!(SlotError(0x81).kind(), ErrorKind::UserDefined(0x81));
    assert_eq!(SlotError(0xC0).kind(), ErrorKind::UserDefined(0xC0));
    for b in [0xC1u8, 0xDF, 0xE1, 0xEE, 0xF1, 0xF9, 0xFA] {
        assert_eq!(SlotError(b).kind(), ErrorKind::Reserved(b), "{b:#04x}");
    }
}

// V13 companion, constructed from CCID 1.1 §5.3.1: slot in the LOW byte of wValue, seq in
// the HIGH byte. Slot 2, seq 0x0A -> wValue 0x0A02, sent as 02 0A.
#[test]
fn abort_control_request() {
    assert_eq!(abort_request_wvalue(2, 0x0A), 0x0A02);
    assert_eq!(
        abort_request_setup(2, 0x0A, 0),
        [0x21, 0x01, 0x02, 0x0A, 0x00, 0x00, 0x00, 0x00]
    );
    // wIndex is the interface number, little endian
    assert_eq!(
        abort_request_setup(0, 0, 0x0102),
        [0x21, 0x01, 0x00, 0x00, 0x02, 0x01, 0x00, 0x00]
    );
}

// constructed: bmCommandStatus 3 is RFU; bError is not interpreted as an error code then.
#[test]
fn outcome_rfu_command_status() {
    use ccid_usb::proto::{Outcome, outcome};
    assert_eq!(
        outcome(SlotStatus(0xC0), SlotError(0xFE)),
        Outcome::RfuStatus
    );
    // bmCommandStatus 0: bError is RFU and must not be read as a failure
    assert_eq!(outcome(SlotStatus(0x00), SlotError(0xFE)), Outcome::Ok);
}

// A2, from the spec (CCID 1.1 §6.2.6 Table 6.2-2, read with usb_read): the table names 15 codes,
// 01h..7Fh as a parameter index, 00h as "command not supported", C0h..81h as user defined and
// "80h and those filling the gaps" as reserved. The expected class of every one of the 256
// bytes is built here from that wording, independently of `SlotError::kind`.
#[test]
fn error_byte_classification_is_exhaustive() {
    // the 15 named codes of the table, binary column
    const NAMED: [u8; 15] = [
        0xFF, 0xFE, 0xFD, 0xFC, 0xFB, 0xF8, 0xF7, 0xF6, 0xF5, 0xF4, 0xF3, 0xF2, 0xF0, 0xEF, 0xE0,
    ];
    for b in 0..=255u8 {
        let kind = SlotError(b).kind();
        let reserved = b == 0x80 || (b > 0xC0 && !NAMED.contains(&b));
        match b {
            0x00 => assert_eq!(kind, ErrorKind::CommandNotSupported),
            0x01..=0x7F => assert_eq!(kind, ErrorKind::BadParameterIndex(b)),
            0x81..=0xC0 => assert_eq!(kind, ErrorKind::UserDefined(b)),
            _ if reserved => assert_eq!(kind, ErrorKind::Reserved(b), "{b:#04x}"),
            _ => {
                assert!(NAMED.contains(&b));
                assert!(!matches!(kind, ErrorKind::Reserved(_)), "{b:#04x}");
                assert_eq!(SlotError::from_kind(kind), SlotError(b));
            }
        }
    }
    // the reserved set has 80h plus the gaps: F9 FA, F1, EE..E1, DF..C1 = 1 + 2 + 1 + 14 + 31
    let count = (0..=255u8)
        .filter(|&b| matches!(SlotError(b).kind(), ErrorKind::Reserved(_)))
        .count();
    assert_eq!(count, 49);
}
