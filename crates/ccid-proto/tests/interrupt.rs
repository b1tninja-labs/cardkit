//! Interrupt-IN vectors, CCID 1.1 §6.3. These messages have no header and no `dwLength`.

mod common;

use ccid_proto::{Error, HardwareErrorCode, Interrupt, SlotChanges};
use common::check_interrupt;

// V20a, constructed from the bit layout of CCID 1.1 §6.3.1: slot 0 present and changed
// (bits 0 and 1 = 03h), slot 1 changed only, i.e. removed (bit 3 = 08h), slot 2 present with
// no change (bit 4 = 10h). 03h | 08h | 10h = 1Bh.
#[test]
fn notify_three_slots() {
    let bytes = [0x50, 0x1B];
    check_interrupt(
        &bytes,
        &Interrupt::NotifySlotChange(SlotChanges::from_bytes(&[0x1B])),
    );
    let Interrupt::NotifySlotChange(s) = Interrupt::parse(&bytes).unwrap() else {
        panic!()
    };
    assert!(s.present(0) && s.changed(0));
    assert!(!s.present(1) && s.changed(1));
    assert!(s.present(2) && !s.changed(2));
    // bits 6 and 7 are "00b" for the slot that does not exist
    assert!(!s.present(3) && !s.changed(3));
}

// V20b, constructed: five slots need ceil(10 / 8) = 2 bytes; slot 4 is in byte 1 bits 1..0.
#[test]
fn notify_five_slots_two_bytes() {
    let bytes = [0x50, 0x1B, 0x03];
    check_interrupt(
        &bytes,
        &Interrupt::NotifySlotChange(SlotChanges::from_bytes(&[0x1B, 0x03])),
    );
    let Interrupt::NotifySlotChange(s) = Interrupt::parse(&bytes).unwrap() else {
        panic!()
    };
    assert!(s.present(4) && s.changed(4));
    assert_eq!(SlotChanges::byte_len_for_slots(5), 2);
    assert_eq!(SlotChanges::byte_len_for_slots(4), 1);
    assert_eq!(SlotChanges::byte_len_for_slots(1), 1);
    assert_eq!(SlotChanges::byte_len_for_slots(8), 2);
    assert_eq!(SlotChanges::byte_len_for_slots(9), 3);
    // slots beyond the bytes read as 00b
    assert!(!s.present(5) && !s.changed(5) && !s.present(100));
}

// V20c, constructed: four slots; slot 0 changed only (bit 1 = 02h), slot 3 present (bit 6 =
// 40h): 42h. Slot 3 occupies bits 7..6.
#[test]
fn notify_four_slots() {
    let bytes = [0x50, 0x42];
    check_interrupt(
        &bytes,
        &Interrupt::NotifySlotChange(SlotChanges::from_bytes(&[0x42])),
    );
    let Interrupt::NotifySlotChange(s) = Interrupt::parse(&bytes).unwrap() else {
        panic!()
    };
    assert!(!s.present(0) && s.changed(0));
    assert!(s.present(3) && !s.changed(3));
    assert!(!s.present(1) && !s.present(2));
}

// constructed: the writer produces the same bits the reader reads.
#[test]
fn set_slot_bits() {
    let mut b = [0u8; 2];
    SlotChanges::set(&mut b, 0, true, true).unwrap();
    SlotChanges::set(&mut b, 1, false, true).unwrap();
    SlotChanges::set(&mut b, 2, true, false).unwrap();
    SlotChanges::set(&mut b, 4, true, true).unwrap();
    assert_eq!(b, [0x1B, 0x03]);
    // overwrite leaves neighbours alone
    SlotChanges::set(&mut b, 0, false, false).unwrap();
    assert_eq!(b, [0x18, 0x03]);
    assert_eq!(
        SlotChanges::set(&mut b, 8, true, true),
        Err(Error::BufferTooSmall { needed: 3 })
    );
}

// V21, constructed: slot 1, seq 0x2A, overcurrent. 4 bytes: type, bSlot, bSeq, code.
#[test]
fn hardware_error() {
    let bytes = [0x51, 0x01, 0x2A, 0x01];
    let m = Interrupt::HardwareError {
        slot: 1,
        seq: 0x2A,
        code: HardwareErrorCode(0x01),
    };
    check_interrupt(&bytes, &m);
    assert!(HardwareErrorCode(0x01).overcurrent());
    assert!(!HardwareErrorCode(0x02).overcurrent());
}

#[test]
fn interrupt_errors() {
    assert_eq!(
        Interrupt::parse(&[]),
        Err(Error::Truncated { needed: 1, have: 0 })
    );
    assert_eq!(
        Interrupt::parse(&[0x50]),
        Err(Error::Truncated { needed: 2, have: 1 })
    );
    assert_eq!(
        Interrupt::parse(&[0x51, 1, 2]),
        Err(Error::Truncated { needed: 4, have: 3 })
    );
    assert_eq!(
        Interrupt::parse(&[0x51, 1, 2, 3, 4]),
        Err(Error::TrailingBytes { extra: 1 })
    );
    // a bulk type is a valid CCID type, but not on this pipe
    assert_eq!(
        Interrupt::parse(&[0x80, 0]),
        Err(Error::WrongDirection(0x80))
    );
    assert_eq!(
        Interrupt::parse(&[0x62, 0]),
        Err(Error::WrongDirection(0x62))
    );
    assert_eq!(
        Interrupt::parse(&[0x52, 0]),
        Err(Error::UnknownMessageType(0x52))
    );
    let mut small = [0u8; 3];
    assert_eq!(
        Interrupt::HardwareError {
            slot: 0,
            seq: 0,
            code: HardwareErrorCode(1)
        }
        .encode_into(&mut small),
        Err(Error::BufferTooSmall { needed: 4 })
    );
}
