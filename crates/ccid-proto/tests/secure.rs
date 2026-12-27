//! `PC_to_RDR_Secure` and the PIN operation structures, CCID 1.1 §6.1.11.
//!
//! Vectors V11a-V11e of the design document, recomputed. The specification's own examples
//! (§8.1.1 and §8.2.2) give field values only; the message bytes are constructed.

mod common;

use ccid_proto::{
    Command, CommandBody, Error, PinFormatType, PinOperation, pin_digit_limits, pin_operation,
};
use common::{check_command, lim};

fn secure(slot: u8, seq: u8, level: u16, data: &[u8]) -> Command<'_> {
    Command {
        slot,
        seq,
        body: CommandBody::Secure {
            bwi: 0,
            level_parameter: level,
            data,
        },
    }
}

/// Header + abData of a Secure message.
fn frame(slot: u8, seq: u8, level: u16, data: &[u8]) -> Vec<u8> {
    let l = u32::try_from(data.len()).unwrap().to_le_bytes();
    let w = level.to_le_bytes();
    let mut v = vec![0x69, l[0], l[1], l[2], l[3], slot, seq, 0x00, w[0], w[1]];
    v.extend_from_slice(data);
    v
}

// V11a, from the spec (field values of CCID 1.1 §8.1.1: format 00h, block 08h, length format
// 00h, wPINMaxExtraDigit 0808h, validation 01h, no message, wLangId 0409h); bMsgIndex,
// bTeoPrologue and the APDU header 00 20 00 01 are constructed (the example omits the
// former, A10).
//
// dwLength = 1 (bPINOperation) + 14 (fixed structure) + 13 (APDU: 4 + Lc + 8 data) = 28 = 1Ch.
fn v11a_data() -> Vec<u8> {
    let mut d = vec![0x00]; // bPINOperation = verification
    d.extend_from_slice(&[
        0x00, 0x00, 0x08, 0x00, 0x08, 0x08, 0x01, 0x00, 0x09, 0x04, 0x00, 0x00, 0x00, 0x00,
    ]);
    d.extend_from_slice(&[0x00, 0x20, 0x00, 0x01, 0x08, 0, 0, 0, 0, 0, 0, 0, 0]);
    d
}

#[test]
fn secure_pin_verification_v11a() {
    let data = v11a_data();
    assert_eq!(data.len(), 28);
    let bytes = frame(0, 7, 0, &data);
    // byte-exact header: dwLength 1Ch little endian, slot 0, seq 7, bBWI 0, wLevel 0000h
    assert_eq!(
        &bytes[..10],
        &[0x69, 0x1C, 0, 0, 0, 0x00, 0x07, 0x00, 0x00, 0x00]
    );
    assert_eq!(bytes.len(), 38);
    check_command(&bytes, &secure(0, 7, 0, &data));

    let op = pin_operation(0, &data).unwrap().unwrap();
    let PinOperation::Verify(v) = op else {
        panic!("not a verification")
    };
    assert_eq!(v.timeout_s, 0);
    assert_eq!(v.format.format_type(), PinFormatType::Binary);
    assert_eq!((v.block.length_size_bits(), v.block.block_bytes()), (0, 8));
    assert_eq!(v.pin_max_extra_digit, [0x08, 0x08]);
    assert_eq!(v.entry_validation.0, 0x01);
    assert!(v.entry_validation.contains(0x01) && !v.entry_validation.contains(0x03));
    assert_eq!(v.number_message, 0);
    assert_eq!(v.lang_id, 0x0409);
    assert_eq!(v.msg_index, 0);
    assert_eq!(v.teo_prologue, [0, 0, 0]);
    assert_eq!(v.apdu, &data[15..]);
    // abPINApdu begins at message offset 25 (10 header + 1 operation + 14 fixed)
    assert_eq!(&bytes[25..], v.apdu);
    // and re-encodes to the same abData
    let mut out = vec![0u8; op.encoded_len()];
    assert_eq!(op.encode_into(&mut out).unwrap(), data.len());
    assert_eq!(out, data);
}

// V11b, from the spec (field values of CCID 1.1 §8.2.2: format 8Ah, block 47h, length format
// 04h, offsets 00h/08h, wPINMaxExtraDigit 0407h, confirm 01h, validation 03h, three messages,
// wLangId 0411h, indexes 00h 01h 02h, APDU data 20 FF*7 20 FF*7 with Lc 10h); bTeoPrologue
// and the APDU header 00 24 00 01 are constructed.
//
// Fixed part 13 bytes + indexes 3 + prologue 3 = 19 bytes of structure, APDU 5 + 16 = 21,
// dwLength = 1 + 19 + 21 = 41 = 29h. bTeoPrologue at offset 27, abPINApdu at offset 30.
fn v11b_data() -> Vec<u8> {
    let mut d = vec![0x01]; // bPINOperation = modification
    d.extend_from_slice(&[
        0x00, 0x8A, 0x47, 0x04, 0x00, 0x08, 0x07, 0x04, 0x01, 0x03, 0x03, 0x11, 0x04,
    ]);
    d.extend_from_slice(&[0x00, 0x01, 0x02]); // bMsgIndex1..3
    d.extend_from_slice(&[0x00, 0x00, 0x00]); // bTeoPrologue
    d.extend_from_slice(&[0x00, 0x24, 0x00, 0x01, 0x10]);
    d.extend_from_slice(&[0x20, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    d.extend_from_slice(&[0x20, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    d
}

#[test]
fn secure_pin_modification_v11b() {
    let data = v11b_data();
    assert_eq!(data.len(), 41);
    let bytes = frame(1, 8, 0, &data);
    assert_eq!(
        &bytes[..10],
        &[0x69, 0x29, 0, 0, 0, 0x01, 0x08, 0x00, 0x00, 0x00]
    );
    check_command(&bytes, &secure(1, 8, 0, &data));

    let PinOperation::Modify(m) = pin_operation(0, &data).unwrap().unwrap() else {
        panic!("not a modification")
    };
    assert_eq!(m.format.0, 0x8A);
    assert_eq!(m.block.0, 0x47);
    assert_eq!(m.length_format.0, 0x04);
    assert_eq!(
        (m.insertion_offset_old, m.insertion_offset_new),
        (0x00, 0x08)
    );
    // A7: the codec does not decide which byte is the minimum
    assert_eq!(m.pin_max_extra_digit, [0x07, 0x04]);
    assert_eq!(m.confirm.0, 0x01);
    assert!(m.confirm.confirmation_requested() && !m.confirm.current_pin_requested());
    assert_eq!(m.entry_validation.0, 0x03);
    assert_eq!(m.number_message, 3);
    assert_eq!(m.lang_id, 0x0411);
    assert_eq!(m.tail.len(), 3 + 3 + 21);

    let t = m.tail_layout().unwrap();
    assert_eq!(t.msg_indices, &[0x00, 0x01, 0x02]);
    assert_eq!(t.teo_prologue, [0, 0, 0]);
    // abPINApdu at message offset 30
    assert_eq!(&bytes[30..], t.apdu);
    assert_eq!(t.apdu.len(), 21);
}

// V11d, constructed: bNumberMessage 01h, one bMsgIndex, so bTeoPrologue at offset 25 and the
// APDU at 28 (the "25 or 26 or 27" and "28 or 29 or 30" columns of §6.1.11.7). Structure
// 13 + 1 + 3 = 17, APDU 21, dwLength = 1 + 17 + 21 = 39 = 27h. This depends on the reading
// of ambiguity A6.
#[test]
fn secure_pin_modification_one_message_v11d() {
    let mut data = vec![0x01];
    data.extend_from_slice(&[
        0x00, 0x8A, 0x47, 0x04, 0x00, 0x08, 0x07, 0x04, 0x01, 0x03, 0x01, 0x11, 0x04,
    ]);
    data.push(0x00); // bMsgIndex1
    data.extend_from_slice(&[0xA1, 0xA2, 0xA3]); // bTeoPrologue
    data.extend_from_slice(&[0x00, 0x24, 0x00, 0x01, 0x10]);
    data.extend_from_slice(&[0x20; 16]);
    assert_eq!(data.len(), 39);
    let bytes = frame(1, 8, 0, &data);
    check_command(&bytes, &secure(1, 8, 0, &data));
    let PinOperation::Modify(m) = PinOperation::parse(&data).unwrap() else {
        panic!()
    };
    let t = m.tail_layout().unwrap();
    assert_eq!(t.msg_indices, &[0x00]);
    assert_eq!(t.teo_prologue, [0xA1, 0xA2, 0xA3]);
    assert_eq!(&bytes[28..], t.apdu);
    assert_eq!(t.apdu.len(), 21);
    // prologue at message offset 25
    assert_eq!(&bytes[25..28], &[0xA1, 0xA2, 0xA3]);
}

// A6: bNumberMessage 00h and FFh have no stated layout. The tail stays raw and the split
// refuses to guess.
#[test]
fn modify_tail_layout_refuses_to_guess() {
    for n in [0x00u8, 0xFF] {
        let mut data = vec![0x01];
        data.extend_from_slice(&[
            0x00, 0x8A, 0x47, 0x04, 0x00, 0x08, 0x07, 0x04, 0x01, 0x03, n, 0x11, 0x04,
        ]);
        data.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7]);
        let PinOperation::Modify(m) = PinOperation::parse(&data).unwrap() else {
            panic!()
        };
        assert_eq!(m.tail, &[1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(m.tail_layout(), None);
        let mut out = vec![0u8; data.len()];
        PinOperation::Modify(m).encode_into(&mut out).unwrap();
        assert_eq!(out, data, "raw tail must round trip");
    }
}

// V11c, constructed: operations without a structure have dwLength 1; 06h carries the 3 byte
// bTeoPrologue of CCID 1.1 §6.1.11.8 (value AA BB CC is invented).
#[test]
fn secure_operations_without_structure_v11c() {
    let bytes = [0x69, 0x01, 0, 0, 0, 0x00, 0x09, 0, 0, 0, 0x02];
    check_command(&bytes, &secure(0, 9, 0, &[0x02]));
    assert_eq!(
        pin_operation(0, &[0x02]).unwrap(),
        Some(PinOperation::TransferPin)
    );
    assert_eq!(
        PinOperation::parse(&[0x03]).unwrap(),
        PinOperation::WaitIccResponse
    );
    assert_eq!(PinOperation::parse(&[0x04]).unwrap(), PinOperation::Cancel);

    let bytes = [
        0x69, 0x04, 0, 0, 0, 0x00, 0x0A, 0, 0, 0, 0x06, 0xAA, 0xBB, 0xCC,
    ];
    check_command(&bytes, &secure(0, 0x0A, 0, &[0x06, 0xAA, 0xBB, 0xCC]));
    assert_eq!(
        PinOperation::parse(&[0x06, 0xAA, 0xBB, 0xCC]).unwrap(),
        PinOperation::SendNextPart {
            teo_prologue: [0xAA, 0xBB, 0xCC]
        }
    );
    let mut out = [0u8; 4];
    let op = PinOperation::SendNextPart {
        teo_prologue: [0xAA, 0xBB, 0xCC],
    };
    assert_eq!(op.encode_into(&mut out).unwrap(), 4);
    assert_eq!(out, [0x06, 0xAA, 0xBB, 0xCC]);
}

// V11e, constructed: wLevelParameter 0002h makes abData a continuation, not a structure.
#[test]
fn secure_continuation_v11e() {
    let bytes = [
        0x69, 0x02, 0, 0, 0, 0x00, 0x0B, 0x00, 0x02, 0x00, 0xDE, 0xAD,
    ];
    check_command(&bytes, &secure(0, 0x0B, 2, &[0xDE, 0xAD]));
    assert_eq!(pin_operation(2, &[0xDE, 0xAD]).unwrap(), None);
    assert_eq!(pin_operation(0x0010, &[]).unwrap(), None);
    // 0001h still starts with a structure
    assert!(pin_operation(1, &[0x04]).unwrap().is_some());
}

// A21: bPINOperation 05h has no stated structure; the bytes after it are carried raw.
#[test]
fn operation_05_is_opaque() {
    assert_eq!(
        PinOperation::parse(&[0x05]).unwrap(),
        PinOperation::ResendLastIBlock { rest: &[] }
    );
    let op = PinOperation::parse(&[0x05, 0x11, 0x22]).unwrap();
    assert_eq!(
        op,
        PinOperation::ResendLastIBlock {
            rest: &[0x11, 0x22]
        }
    );
    let mut out = [0u8; 3];
    op.encode_into(&mut out).unwrap();
    assert_eq!(out, [0x05, 0x11, 0x22]);
}

// constructed: malformed structures.
#[test]
fn malformed_pin_structures() {
    assert_eq!(
        PinOperation::parse(&[]),
        Err(Error::PinStructureTruncated { needed: 1, have: 0 })
    );
    assert_eq!(
        PinOperation::parse(&[0x07]),
        Err(Error::BadFieldValue {
            field: "bPINOperation",
            offset: 10,
            value: 7
        })
    );
    // verification needs 1 + 14 bytes
    assert_eq!(
        PinOperation::parse(&[0x00; 10]),
        Err(Error::PinStructureTruncated {
            needed: 15,
            have: 10
        })
    );
    // modification needs 1 + 13 bytes
    assert_eq!(
        PinOperation::parse(&[0x01; 5]),
        Err(Error::PinStructureTruncated {
            needed: 14,
            have: 5
        })
    );
    assert_eq!(
        PinOperation::parse(&[0x06, 1, 2]),
        Err(Error::PinStructureTruncated { needed: 4, have: 3 })
    );
    assert_eq!(
        PinOperation::parse(&[0x06, 1, 2, 3, 4]),
        Err(Error::TrailingBytes { extra: 1 })
    );
    assert_eq!(
        PinOperation::parse(&[0x04, 0]),
        Err(Error::TrailingBytes { extra: 1 })
    );
    let mut small = [0u8; 3];
    assert_eq!(
        PinOperation::SendNextPart {
            teo_prologue: [0; 3]
        }
        .encode_into(&mut small),
        Err(Error::BufferTooSmall { needed: 4 })
    );
}

// The codec does not enforce device side rules: Secure carrying an INS other than 20h or 24h
// (CCID 1.1 §6.1.11, "should reject") still parses.
#[test]
fn secure_does_not_police_ins() {
    let mut data = v11a_data();
    data[16] = 0xCA; // the INS byte of the APDU (abData index 15 is CLA, 16 is INS)
    let bytes = frame(0, 7, 0, &data);
    let c = Command::parse(&bytes, &lim()).unwrap();
    let CommandBody::Secure { data: d, .. } = c.body else {
        panic!()
    };
    assert_eq!(d[16], 0xCA);
    assert!(matches!(
        pin_operation(0, d).unwrap(),
        Some(PinOperation::Verify(_))
    ));
}

// A7, interpretation (CCID 1.1 §6.1.11.2/§6.1.11.7 print "XXYYh", XX minimum, YY maximum; §1.3
// says little endian): wire bytes 07 04 are minimum 4, maximum 7. The V11b vector uses them
// (constructed values); V11a carries the §8.1.1 example 0808h, which cannot tell the order.
#[test]
fn pin_digit_limits_interpretation() {
    let limits = pin_digit_limits([0x07, 0x04]);
    assert_eq!((limits.min, limits.max), (4, 7));
    let data = v11b_data();
    let PinOperation::Modify(m) = pin_operation(0, &data).unwrap().unwrap() else {
        panic!("not a modification")
    };
    assert_eq!(pin_digit_limits(m.pin_max_extra_digit), limits);
}

// Constructed: two messages. With bNumberMessage 02h the table of CCID 1.1 §6.1.11.7 has
// bMsgIndex1 and bMsgIndex2 present and bMsgIndex3 absent, so bTeoPrologue is at offset 26.
#[test]
fn secure_pin_modification_two_messages_puts_the_prologue_at_26() {
    let mut data = vec![0x01];
    data.extend_from_slice(&[
        0x00, 0x8A, 0x47, 0x04, 0x00, 0x08, 0x07, 0x04, 0x01, 0x03, 0x02, 0x11, 0x04,
    ]);
    data.extend_from_slice(&[0x01, 0x02]); // bMsgIndex1, bMsgIndex2
    data.extend_from_slice(&[0xA1, 0xA2, 0xA3]); // bTeoPrologue
    data.extend_from_slice(&[0x00, 0x24, 0x00, 0x01]);
    let bytes = frame(1, 8, 0, &data);
    let PinOperation::Modify(m) = PinOperation::parse(&data).unwrap() else {
        panic!()
    };
    let t = m.tail_layout().unwrap();
    assert_eq!(t.msg_indices, &[0x01, 0x02]);
    assert_eq!(&bytes[26..29], &t.teo_prologue);
    assert_eq!(&bytes[29..], t.apdu);
}
