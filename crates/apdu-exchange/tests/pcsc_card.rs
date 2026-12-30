//! Against a running PC/SC service and a real or virtual PIV card. Ignored by default.
//!
//! Set `CARDKIT_PCSC_READER` to the name of the reader, then
//! `cargo test -p apdu-exchange --features pcsc --test pcsc_card -- --ignored --test-threads=1`. With `CARDKIT_PCSC_TEST_PIN` set to
//! the PIN of a **test card**, the disposition test also verifies it. It first asks how many tries are
//! left and verifies only if none has been used, so a wrong value costs at most one try. The count of an
//! unused card is 3, or `CARDKIT_PCSC_TEST_TRIES`. `CARDKIT_PCSC_NO_KEYPAD=1` says the reader has no
//! keypad and runs the test that expects that.

#![cfg(feature = "pcsc")]

use std::ffi::CString;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use apdu_core::Command;
use apdu_exchange::pcsc::list_readers;
use apdu_exchange::pcsc::{Card, Disposition, Error, PinEntry};
use apdu_exchange::{Buffers, Policy, Transmit, exchange};

const PIV_AID: [u8; 11] = [0xA0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0];

fn reader() -> CString {
    let wanted = std::env::var("CARDKIT_PCSC_READER").expect("CARDKIT_PCSC_READER is not set");
    list_readers()
        .expect("the PC/SC service")
        .into_iter()
        .find(|name| name.to_string_lossy() == wanted)
        .unwrap_or_else(|| panic!("no reader named {wanted}"))
}

/// Runs one command through `exchange`, returning the data and the status word.
fn run<T: Transmit<Error = Error>>(card: &mut T, command: &Command<'_>) -> (Vec<u8>, u16) {
    let mut scratch = [0; 261];
    let mut received = [0; 258];
    let mut out = [0; 4096];
    let response = exchange(
        card,
        command,
        &Policy::default(),
        Buffers {
            command: &mut scratch,
            response: &mut received,
        },
        &mut out,
    )
    .expect("the exchange");
    (response.data.to_vec(), u16::from(response.status))
}

fn select<T: Transmit<Error = Error>>(card: &mut T) -> u16 {
    let command = Command::new(0, 0xA4, 4, 0).with_data(&PIV_AID).with_le(256);
    run(card, &command).1
}

fn get_data<T: Transmit<Error = Error>>(card: &mut T, tag: &[u8]) -> (Vec<u8>, u16) {
    let mut field = vec![0x5C, u8::try_from(tag.len()).unwrap()];
    field.extend(tag);
    let command = Command::new(0, 0xCB, 0x3F, 0xFF)
        .with_data(&field)
        .with_le(256);
    run(card, &command)
}

#[test]
#[ignore = "needs a PC/SC service, a reader and a PIV card"]
fn a_piv_card_is_selected_and_read_through_a_transaction() {
    let mut card = Card::connect(&reader()).expect("connect");
    assert_eq!(card.atr().expect("atr").first().copied(), Some(0x3B));

    let mut held = card.transaction().expect("transaction");
    assert_eq!(select(&mut held), 0x9000);
    let (chuid, status) = get_data(&mut held, &[0x5F, 0xC1, 0x02]);
    assert_eq!(status, 0x9000);
    assert_eq!(chuid.first().copied(), Some(0x53));
    held.end(Disposition::LeaveCard).expect("end");

    // The handle is usable again outside the transaction.
    assert_eq!(select(&mut card), 0x9000);
}

/// An object longer than one response: GET RESPONSE goes through the transport. The card must hold
/// a certificate for slot 9A of more than 256 bytes.
#[test]
#[ignore = "needs a PC/SC service, a reader and a PIV card with a 9A certificate"]
fn a_long_object_is_reassembled() {
    let mut card = Card::connect(&reader()).expect("connect");
    let mut held = card.transaction().expect("transaction");
    assert_eq!(select(&mut held), 0x9000);
    let (object, status) = get_data(&mut held, &[0x5F, 0xC1, 0x05]);
    assert_eq!(status, 0x9000);
    assert!(object.len() > 256, "{} bytes", object.len());
    // Tag 53 with a two-byte length that accounts for all that arrived.
    assert_eq!(object[..2], [0x53, 0x82]);
    let stated = usize::from(u16::from_be_bytes([object[2], object[3]]));
    assert_eq!(stated, object.len() - 4);
}

#[test]
#[ignore = "needs a PC/SC service, a reader and a card"]
fn a_transaction_keeps_another_connection_waiting() {
    let name = reader();
    let mut card = Card::connect(&name).expect("connect");
    let held = card.transaction().expect("transaction");

    let (done, waiting) = mpsc::channel();
    let other = thread::spawn(move || {
        let mut second = Card::connect(&name).expect("second connect");
        drop(second.transaction().expect("second transaction"));
        done.send(()).unwrap();
    });
    assert!(
        waiting.recv_timeout(Duration::from_secs(2)).is_err(),
        "the second transaction started while the first was held"
    );
    drop(held);
    waiting
        .recv_timeout(Duration::from_secs(10))
        .expect("the second transaction never started");
    other.join().unwrap();
}

/// Whether the answer to an empty VERIFY says that all `tries` are left (`63 CX`, SP 800-73-5 Part 2
/// §3.2.1).
fn unused(status: u16, tries: u8) -> bool {
    tries > 0 && tries < 16 && status == 0x63C0 | u16::from(tries)
}

#[test]
fn a_pin_is_tried_only_on_an_unused_counter() {
    assert!(unused(0x63C3, 3));
    for status in [0x63C2, 0x63C0, 0x6983, 0x9000, 0x6A88] {
        assert!(!unused(status, 3), "{status:04X}");
    }
}

/// `disconnect(LeaveCard)` keeps a verified PIN; dropping the transport resets the card.
#[test]
#[ignore = "needs a test PIV card and CARDKIT_PCSC_TEST_PIN"]
fn leaving_the_card_keeps_the_pin_and_dropping_resets_it() {
    let Ok(pin) = std::env::var("CARDKIT_PCSC_TEST_PIN") else {
        return;
    };
    let name = reader();
    let mut field = [0xFF; 8];
    field[..pin.len()].copy_from_slice(pin.as_bytes());
    let verify = Command::new(0, 0x20, 0, 0x80).with_data(&field);
    let ask = Command::new(0, 0x20, 0, 0x80);

    let mut card = Card::connect(&name).expect("connect");
    assert_eq!(select(&mut card), 0x9000);
    let tries = std::env::var("CARDKIT_PCSC_TEST_TRIES")
        .map_or(3, |n| n.parse().expect("CARDKIT_PCSC_TEST_TRIES"));
    let before = run(&mut card, &ask).1;
    assert!(
        unused(before, tries),
        "no PIN sent: the card answered {before:04X}, not {tries} unused tries"
    );
    assert_eq!(run(&mut card, &verify).1, 0x9000);
    card.disconnect(Disposition::LeaveCard).expect("disconnect");

    let mut card = Card::connect(&name).expect("connect");
    assert_eq!(run(&mut card, &ask).1, 0x9000, "LeaveCard lost the PIN");
    drop(card);

    let mut card = Card::connect(&name).expect("connect");
    assert_eq!(select(&mut card), 0x9000);
    let status = run(&mut card, &ask).1;
    assert_eq!(status & 0xFFF0, 0x63C0, "drop did not reset the card");
}

/// `vsmartcard`'s virtual reader has no keypad: the feature list is asked for and nothing is sent
/// to the card.
#[test]
#[ignore = "needs a PC/SC service and a card in a reader without a keypad"]
fn a_reader_without_a_keypad_says_so() {
    // On a reader with a keypad this would start a real PIN entry.
    if std::env::var("CARDKIT_PCSC_NO_KEYPAD").as_deref() != Ok("1") {
        eprintln!("skipped: CARDKIT_PCSC_NO_KEYPAD is not 1");
        return;
    }
    let mut card = Card::connect(&reader()).expect("connect");
    let mut held = card.transaction().expect("transaction");
    let mut response = [0; 258];
    let verify = [0, 0x20, 0, 0x80, 8, 255, 255, 255, 255, 255, 255, 255, 255];
    let entry = PinEntry::ascii(6, 8, 8);
    assert_eq!(
        held.verify_on_reader(&entry, &verify, &mut response),
        Ok(None)
    );
    assert_eq!(select(&mut held), 0x9000);
}

#[test]
#[ignore = "needs a PC/SC service"]
fn a_reader_that_is_not_there_is_an_error() {
    let name = CString::new("no such reader").unwrap();
    assert!(matches!(Card::connect(&name), Err(Error::UNKNOWN_READER)));
}
