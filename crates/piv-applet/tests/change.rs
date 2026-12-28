//! CHANGE REFERENCE DATA and RESET RETRY COUNTER.
//!
//! The command bytes are CONSTRUCTED from the syntax of SP 800-73-5 Part 2 §3.2.2 and §3.2.3; every PIN and PUK
//! is a constructed test value.

mod common;

use apdu_core::{Command, Error, StatusWord};
use common::{Card, select, send};
use piv_applet::{
    KeyBackend, KeyError, MAX_PUK_RETRIES, MAX_RESPONSE_LEN, PivApplet, PukConfigError,
};
use piv_model::{AlgorithmId, KeyRef, MechanismId, PIV_AID};

const PIN: &[u8] = b"000000";
const OLD: [u8; 8] = *b"000000\xFF\xFF";
const NEW: [u8; 8] = *b"2222222\xFF";
const WRONG: [u8; 8] = *b"111111\xFF\xFF";
/// A PUK may hold any bytes: these include `00`, `FF` and no digit at all.
const PUK: [u8; 8] = [0x00, 0xFF, 0x80, 0x7F, b'a', 0x01, 0xFE, 0x10];
const NEW_PUK: [u8; 8] = [0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
const BAD_PUK: [u8; 8] = [0x55; 8];

const OK: StatusWord = StatusWord(0x9000);

/// A selected card with the PIN and the PUK, three retries each.
fn card() -> Card<'static> {
    let applet = PivApplet::new()
        .with_pin(PIN, 3)
        .unwrap()
        .with_puk(&PUK, 3)
        .unwrap();
    selected(applet)
}

fn selected(applet: PivApplet<'static>) -> Card<'static> {
    let mut c = Card {
        applet,
        sent: Vec::new(),
    };
    assert_eq!(send(&mut c, &select(&PIV_AID)).1, OK);
    c
}

fn run(c: &mut Card<'_>, cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8]) -> StatusWord {
    let cmd = Command::new(cla, ins, p1, p2).with_data(data);
    let (out, sw) = send(c, &cmd);
    assert!(out.is_empty(), "no data is returned");
    sw
}

fn both(first: &[u8], second: &[u8]) -> Vec<u8> {
    [first, second].concat()
}

/// CHANGE REFERENCE DATA of `p2`.
fn change(c: &mut Card<'_>, p2: u8, current: &[u8], new: &[u8]) -> StatusWord {
    run(c, 0x00, 0x24, 0x00, p2, &both(current, new))
}

/// RESET RETRY COUNTER.
fn unblock(c: &mut Card<'_>, puk: &[u8], new: &[u8]) -> StatusWord {
    run(c, 0x00, 0x2C, 0x00, 0x80, &both(puk, new))
}

fn verify(c: &mut Card<'_>, pin: &[u8]) -> StatusWord {
    run(c, 0x00, 0x20, 0x00, 0x80, pin)
}

fn block_pin(c: &mut Card<'_>) {
    for _ in 0..3 {
        verify(c, &WRONG);
    }
    assert_eq!(c.applet.pin_retries_left(), Some(0));
}

/// Everything CHANGE REFERENCE DATA and RESET RETRY COUNTER may move, of the basic channel.
fn snapshot(a: &PivApplet<'_>) -> (Vec<u8>, [u8; 8], u8, u8, bool) {
    (
        a.pin_reference_data().unwrap().to_vec(),
        *a.puk_reference_data().unwrap(),
        a.pin_retries_left().unwrap(),
        a.puk_retries_left().unwrap(),
        a.is_pin_verified(),
    )
}

#[test]
fn a_right_current_pin_is_replaced_with_no_verify_first() {
    let mut c = card();
    assert_eq!(change(&mut c, 0x80, &OLD, &NEW), OK);
    assert!(c.applet.is_pin_verified());
    assert_eq!(c.applet.pin_reference_data(), Some(&b"2222222"[..]));
    // 00 24 00 80 10 <current> <new>, no Le
    let mut want = vec![0x00, 0x24, 0x00, 0x80, 0x10];
    want.extend(both(&OLD, &NEW));
    assert_eq!(c.sent[1], want);
    assert_eq!(verify(&mut c, &OLD), StatusWord(0x63C2));
    assert_eq!(verify(&mut c, &NEW), OK);
}

#[test]
fn a_six_and_an_eight_digit_new_pin_are_taken() {
    let mut c = card();
    assert_eq!(change(&mut c, 0x80, &OLD, b"12345678"), OK);
    assert_eq!(c.applet.pin_reference_data(), Some(&b"12345678"[..]));
    assert_eq!(change(&mut c, 0x80, b"12345678", &WRONG), OK);
    assert_eq!(c.applet.pin_reference_data(), Some(&b"111111"[..]));
    assert_eq!(verify(&mut c, &WRONG), OK);
}

#[test]
fn a_successful_change_fills_the_counter() {
    let mut c = card();
    verify(&mut c, &WRONG);
    verify(&mut c, &WRONG);
    assert_eq!(change(&mut c, 0x80, &OLD, &NEW), OK);
    assert_eq!(c.applet.pin_retries_left(), Some(3));
}

#[test]
fn a_wrong_current_pin_spends_a_retry_and_changes_nothing_else() {
    let mut c = card();
    assert_eq!(verify(&mut c, &OLD), OK);
    assert_eq!(change(&mut c, 0x80, &WRONG, &NEW), StatusWord(0x63C2));
    assert!(!c.applet.is_pin_verified());
    assert_eq!(c.applet.pin_reference_data(), Some(PIN));
    assert_eq!(c.applet.puk_retries_left(), Some(3));
}

#[test]
fn a_blocked_pin_cannot_be_changed() {
    let mut c = card();
    block_pin(&mut c);
    assert_eq!(change(&mut c, 0x80, &OLD, &NEW), StatusWord(0x6983));
    assert_eq!(c.applet.pin_reference_data(), Some(PIN));
    assert_eq!(c.applet.pin_retries_left(), Some(0));
    assert!(!c.applet.is_pin_verified());
}

#[test]
fn the_last_wrong_change_blocks_the_pin() {
    let mut c = card();
    assert_eq!(change(&mut c, 0x80, &WRONG, &NEW), StatusWord(0x63C2));
    assert_eq!(change(&mut c, 0x80, &WRONG, &NEW), StatusWord(0x63C1));
    assert_eq!(change(&mut c, 0x80, &WRONG, &NEW), StatusWord(0x63C0));
    assert_eq!(verify(&mut c, &OLD), StatusWord(0x6983));
}

#[test]
fn a_badly_formed_pin_value_or_length_is_6a80_and_costs_nothing() {
    let mut c = card();
    verify(&mut c, &OLD);
    let before = snapshot(&c.applet);
    let bad: [u8; 8] = *b"12345\xFF\xFF\xFF";
    for data in [
        both(&OLD, &bad),
        both(&OLD, b"123456\x00\x00"),
        both(&OLD, b"abcdef\xFF\xFF"),
        both(&OLD, b"123456\xFF7"),
        // A wrong current PIN with a bad new one, and a bad current one.
        both(&WRONG, &bad),
        both(&bad, &NEW),
        Vec::new(),
        OLD.to_vec(),
        both(&OLD, &NEW[..7]),
        both(&OLD, &both(&NEW, &[0xFF])),
    ] {
        assert_eq!(
            run(&mut c, 0x00, 0x24, 0x00, 0x80, &data),
            StatusWord(0x6A80),
            "{data:02X?}"
        );
        assert_eq!(snapshot(&c.applet), before, "{data:02X?}");
    }
}

#[test]
fn the_puk_is_changed_whatever_its_bytes_and_leaves_the_pin_alone() {
    let mut c = card();
    verify(&mut c, &WRONG);
    verify(&mut c, &OLD);
    assert_eq!(change(&mut c, 0x81, &PUK, &NEW_PUK), OK);
    assert_eq!(c.applet.puk_reference_data(), Some(&NEW_PUK));
    assert!(c.applet.is_pin_verified());
    assert_eq!(c.applet.pin_reference_data(), Some(PIN));
    assert_eq!(unblock(&mut c, &PUK, &NEW), StatusWord(0x63C2));
    assert_eq!(unblock(&mut c, &NEW_PUK, &NEW), OK);
}

#[test]
fn a_wrong_current_puk_spends_a_puk_retry_and_leaves_the_pin_status() {
    let mut c = card();
    verify(&mut c, &OLD);
    assert_eq!(change(&mut c, 0x81, &BAD_PUK, &NEW_PUK), StatusWord(0x63C2));
    assert_eq!(c.applet.puk_reference_data(), Some(&PUK));
    assert_eq!(c.applet.pin_retries_left(), Some(3));
    assert!(
        c.applet.is_pin_verified(),
        "the status of another reference"
    );
}

#[test]
fn a_successful_puk_change_fills_its_counter() {
    let mut c = card();
    change(&mut c, 0x81, &BAD_PUK, &NEW_PUK);
    assert_eq!(change(&mut c, 0x81, &PUK, &NEW_PUK), OK);
    assert_eq!(c.applet.puk_retries_left(), Some(3));
}

#[test]
fn a_blocked_puk_neither_changes_nor_unblocks() {
    let mut c = card();
    block_pin(&mut c);
    assert_eq!(change(&mut c, 0x81, &BAD_PUK, &NEW_PUK), StatusWord(0x63C2));
    assert_eq!(unblock(&mut c, &BAD_PUK, &NEW), StatusWord(0x63C1));
    assert_eq!(change(&mut c, 0x81, &BAD_PUK, &NEW_PUK), StatusWord(0x63C0));
    let before = snapshot(&c.applet);
    assert_eq!(change(&mut c, 0x81, &PUK, &NEW_PUK), StatusWord(0x6983));
    assert_eq!(unblock(&mut c, &PUK, &NEW), StatusWord(0x6983));
    assert_eq!(snapshot(&c.applet), before);
}

#[test]
fn every_byte_of_the_puk_is_compared() {
    for at in 0..8 {
        let mut c = card();
        let mut wrong = PUK;
        wrong[at] ^= 1;
        assert_eq!(
            unblock(&mut c, &wrong, &NEW),
            StatusWord(0x63C2),
            "byte {at}"
        );
    }
}

#[test]
fn the_puk_unblocks_the_pin_with_a_new_one() {
    let mut c = card();
    block_pin(&mut c);
    unblock(&mut c, &BAD_PUK, &NEW);
    assert_eq!(unblock(&mut c, &PUK, &NEW), OK);
    assert_eq!(c.applet.pin_retries_left(), Some(3));
    assert_eq!(c.applet.puk_retries_left(), Some(3));
    assert_eq!(c.applet.pin_reference_data(), Some(&b"2222222"[..]));
    assert!(!c.applet.is_pin_verified(), "Part 2 §3.2.3: not changed");
    // 00 2C 00 80 10 <PUK> <new PIN>, no Le
    let mut want = vec![0x00, 0x2C, 0x00, 0x80, 0x10];
    want.extend(both(&PUK, &NEW));
    assert_eq!(c.sent.last(), Some(&want));
    assert_eq!(verify(&mut c, &NEW), OK);
}

#[test]
fn an_unblock_leaves_a_verified_status_as_it_was() {
    let mut c = card();
    verify(&mut c, &OLD);
    assert_eq!(unblock(&mut c, &PUK, &NEW), OK);
    assert!(c.applet.is_pin_verified());
}

#[test]
fn a_wrong_puk_ends_the_pin_status_and_leaves_the_pin_and_its_counter() {
    let mut c = card();
    verify(&mut c, &WRONG);
    verify(&mut c, &OLD);
    assert_eq!(unblock(&mut c, &BAD_PUK, &NEW), StatusWord(0x63C2));
    assert!(!c.applet.is_pin_verified());
    assert_eq!(c.applet.pin_reference_data(), Some(PIN));
    assert_eq!(c.applet.pin_retries_left(), Some(3));
    block_pin(&mut c);
    unblock(&mut c, &BAD_PUK, &NEW);
    assert_eq!(c.applet.pin_retries_left(), Some(0));
}

#[test]
fn a_badly_formed_new_pin_or_length_in_an_unblock_costs_nothing() {
    let mut c = card();
    verify(&mut c, &OLD);
    let before = snapshot(&c.applet);
    let bad: [u8; 8] = *b"12345\xFF\xFF\xFF";
    for data in [
        both(&PUK, &bad),
        both(&BAD_PUK, &bad),
        Vec::new(),
        PUK.to_vec(),
        both(&PUK, &NEW[..7]),
        both(&PUK, &both(&NEW, &[0xFF])),
    ] {
        assert_eq!(
            run(&mut c, 0x00, 0x2C, 0x00, 0x80, &data),
            StatusWord(0x6A80),
            "{data:02X?}"
        );
        assert_eq!(snapshot(&c.applet), before, "{data:02X?}");
    }
}

#[test]
fn other_key_references_are_6a88() {
    let mut c = card();
    let before = snapshot(&c.applet);
    for p2 in [0x00, 0x01, 0x96, 0x97, 0x98, 0x9B, 0xFF] {
        assert_eq!(
            change(&mut c, p2, &OLD, &NEW),
            StatusWord(0x6A88),
            "{p2:02X}"
        );
    }
    for p2 in [0x00, 0x81, 0x96, 0x97, 0x98, 0x9B, 0xFF] {
        let data = both(&PUK, &NEW);
        assert_eq!(
            run(&mut c, 0x00, 0x2C, 0x00, p2, &data),
            StatusWord(0x6A88),
            "{p2:02X}"
        );
    }
    assert_eq!(snapshot(&c.applet), before);
}

#[test]
fn a_p1_other_than_00_is_6a86() {
    let mut c = card();
    let before = snapshot(&c.applet);
    for p1 in [0x01, 0x80, 0xFF] {
        let data = both(&OLD, &NEW);
        assert_eq!(run(&mut c, 0x00, 0x24, p1, 0x80, &data), StatusWord(0x6A86));
        let data = both(&PUK, &NEW);
        assert_eq!(run(&mut c, 0x00, 0x2C, p1, 0x80, &data), StatusWord(0x6A86));
    }
    assert_eq!(snapshot(&c.applet), before);
}

#[test]
fn a_reference_that_is_not_configured_is_refused() {
    let mut c = selected(PivApplet::new().with_pin(PIN, 3).unwrap());
    assert_eq!(c.applet.puk_retries_left(), None);
    assert_eq!(c.applet.puk_reference_data(), None);
    assert_eq!(change(&mut c, 0x81, &PUK, &NEW_PUK), StatusWord(0x6A88));
    assert_eq!(unblock(&mut c, &PUK, &NEW), StatusWord(0x6A81));

    let mut c = selected(PivApplet::new().with_puk(&PUK, 3).unwrap());
    assert_eq!(c.applet.pin_reference_data(), None);
    assert_eq!(change(&mut c, 0x80, &OLD, &NEW), StatusWord(0x6A88));
    assert_eq!(unblock(&mut c, &PUK, &NEW), StatusWord(0x6A88));
    assert_eq!(change(&mut c, 0x81, &PUK, &NEW_PUK), OK);
}

#[test]
fn before_select_both_are_6a81_and_compare_nothing() {
    let mut c = card();
    c.applet.reset();
    let before = snapshot(&c.applet);
    assert_eq!(change(&mut c, 0x80, &WRONG, &NEW), StatusWord(0x6A81));
    assert_eq!(change(&mut c, 0x80, &OLD, &NEW), StatusWord(0x6A81));
    assert_eq!(unblock(&mut c, &BAD_PUK, &NEW), StatusWord(0x6A81));
    assert_eq!(unblock(&mut c, &PUK, &NEW), StatusWord(0x6A81));
    assert_eq!(snapshot(&c.applet), before);
}

#[test]
fn chaining_and_secure_messaging_classes_are_refused() {
    let mut c = card();
    let before = snapshot(&c.applet);
    for (cla, want) in [(0x10, 0x6E00), (0x0C, 0x6882)] {
        for ins in [0x24, 0x2C] {
            let data = both(&OLD, &NEW);
            assert_eq!(run(&mut c, cla, ins, 0x00, 0x80, &data), StatusWord(want));
        }
    }
    assert_eq!(snapshot(&c.applet), before);
}

#[test]
fn a_buffer_too_small_changes_no_reference_data_counter_or_status() {
    let mut c = card();
    verify(&mut c, &WRONG);
    verify(&mut c, &OLD);
    let before = snapshot(&c.applet);
    let command = |ins, p2, data: Vec<u8>| {
        let mut bytes = vec![0x00, ins, 0x00, p2, 0x10];
        bytes.extend(data);
        bytes
    };
    for bytes in [
        command(0x24, 0x80, both(&OLD, &NEW)),
        command(0x24, 0x80, both(&WRONG, &NEW)),
        command(0x24, 0x81, both(&PUK, &NEW_PUK)),
        command(0x24, 0x81, both(&BAD_PUK, &NEW_PUK)),
        command(0x2C, 0x80, both(&PUK, &NEW)),
        command(0x2C, 0x80, both(&BAD_PUK, &NEW)),
    ] {
        for size in [0, 1] {
            let mut out = vec![0xEE; size];
            let result = c.applet.process(&bytes, &mut out);
            assert!(matches!(result, Err(Error::BufferTooSmall { .. })));
            assert_eq!(snapshot(&c.applet), before, "{bytes:02X?}");
        }
    }
    let mut out = [0; MAX_RESPONSE_LEN];
    let n = c
        .applet
        .process(&command(0x24, 0x80, both(&OLD, &NEW)), &mut out)
        .unwrap();
    assert_eq!(&out[..n], [0x90, 0x00]);
}

#[test]
fn changed_reference_data_and_counts_survive_a_rebuild() {
    let mut c = card();
    change(&mut c, 0x81, &PUK, &NEW_PUK);
    change(&mut c, 0x80, &OLD, &NEW);
    verify(&mut c, &WRONG);
    unblock(&mut c, &BAD_PUK, &OLD);
    unblock(&mut c, &BAD_PUK, &OLD);

    let pin = c.applet.pin_reference_data().unwrap().to_vec();
    let puk = *c.applet.puk_reference_data().unwrap();
    let pin_left = c.applet.pin_retries_left().unwrap();
    let puk_left = c.applet.puk_retries_left().unwrap();
    assert_eq!((pin_left, puk_left), (2, 1));
    let mut c = selected(
        PivApplet::new()
            .with_pin_retries_left(&pin, 3, pin_left)
            .unwrap()
            .with_puk_retries_left(&puk, 3, puk_left)
            .unwrap(),
    );
    assert_eq!(c.applet.puk_retries_left(), Some(1));
    assert_eq!(verify(&mut c, &OLD), StatusWord(0x63C1));
    assert_eq!(unblock(&mut c, &NEW_PUK, &OLD), OK);
    assert_eq!(c.applet.puk_retries_left(), Some(3), "the retry value");
}

#[test]
fn a_card_reset_keeps_the_new_reference_data_and_the_counts() {
    let mut c = card();
    change(&mut c, 0x81, &PUK, &NEW_PUK);
    change(&mut c, 0x80, &OLD, &NEW);
    verify(&mut c, &WRONG);
    unblock(&mut c, &BAD_PUK, &OLD);
    c.applet.reset();
    assert_eq!(c.applet.pin_reference_data(), Some(&b"2222222"[..]));
    assert_eq!(c.applet.puk_reference_data(), Some(&NEW_PUK));
    assert_eq!(c.applet.pin_retries_left(), Some(2));
    assert_eq!(c.applet.puk_retries_left(), Some(2));
}

#[test]
fn the_puk_retry_value_is_1_to_15() {
    let make = |retries| PivApplet::new().with_puk(&PUK, retries).map(|_| ());
    assert_eq!(make(0), Err(PukConfigError::Retries(0)));
    assert_eq!(make(16), Err(PukConfigError::Retries(16)));
    assert_eq!(make(1), Ok(()));
    assert_eq!(make(MAX_PUK_RETRIES), Ok(()));
    let restore = |retries, left| {
        PivApplet::new()
            .with_puk_retries_left(&PUK, retries, left)
            .map(|a| a.puk_retries_left())
    };
    assert_eq!(restore(3, 0), Ok(Some(0)));
    assert_eq!(restore(3, 3), Ok(Some(3)));
    assert_eq!(restore(3, 4), Err(PukConfigError::RetriesLeft(4)));
    assert_eq!(restore(16, 1), Err(PukConfigError::Retries(16)));
    let mut c = selected(
        PivApplet::new()
            .with_pin(PIN, 3)
            .unwrap()
            .with_puk(&PUK, 15)
            .unwrap(),
    );
    assert_eq!(unblock(&mut c, &BAD_PUK, &NEW), StatusWord(0x63CE));
}

#[test]
fn a_change_keeps_to_its_channel_but_the_counter_is_the_cards() {
    let mut c = card();
    verify(&mut c, &OLD);
    // SELECT on channel 1, which opens it.
    let mut out = [0; MAX_RESPONSE_LEN];
    let mut selecting = vec![0x01, 0xA4, 0x04, 0x00, 11];
    selecting.extend(PIV_AID);
    selecting.push(0x00);
    c.applet.process(&selecting, &mut out).unwrap();
    assert_eq!(
        run(&mut c, 0x01, 0x24, 0x00, 0x80, &both(&WRONG, &NEW)),
        StatusWord(0x63C2)
    );
    assert!(c.applet.is_pin_verified_on(0));
    assert_eq!(run(&mut c, 0x01, 0x24, 0x00, 0x80, &both(&OLD, &NEW)), OK);
    assert!(c.applet.is_pin_verified_on(1));
    assert!(c.applet.is_pin_verified_on(0), "left as it was");
    c.applet.reset();
    send(&mut c, &select(&PIV_AID));
    assert_eq!(verify(&mut c, &NEW), OK);
}

#[test]
fn debug_output_does_not_depend_on_the_puk() {
    let a = PivApplet::new().with_puk(&PUK, 3).unwrap();
    let b = PivApplet::new().with_puk(&NEW_PUK, 3).unwrap();
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
}

/// Signs anything with a constructed pattern.
struct Signer;

impl KeyBackend for Signer {
    fn generate(&mut self, _: KeyRef, _: MechanismId, _: &mut [u8]) -> Result<usize, KeyError> {
        Err(KeyError::Unsupported)
    }

    fn sign(
        &mut self,
        _: KeyRef,
        _: AlgorithmId,
        _: &[u8],
        out: &mut [u8],
    ) -> Result<usize, KeyError> {
        out.fill(0x30);
        Ok(out.len())
    }

    fn agree(
        &mut self,
        _: KeyRef,
        _: AlgorithmId,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, KeyError> {
        Err(KeyError::Unsupported)
    }
}

#[test]
fn a_change_verifies_the_pin_but_is_not_the_verify_of_the_signature_key() {
    let applet = PivApplet::new()
        .with_pin(PIN, 3)
        .unwrap()
        .with_backend(Signer);
    let mut c = Card {
        applet,
        sent: Vec::new(),
    };
    send(&mut c, &select(&PIV_AID));
    // 7C { 82 00, 81 <32 bytes> }, ECC P-256.
    let mut template = vec![0x7C, 0x24, 0x82, 0x00, 0x81, 0x20];
    template.extend([0x5A; 32]);
    let sign = |c: &mut Card<'_, Signer>, key| {
        let cmd = Command::new(0x00, 0x87, 0x11, key)
            .with_data(&template)
            .with_le(256);
        send(c, &cmd).1
    };
    let data = both(&OLD, &NEW);
    let change = Command::new(0x00, 0x24, 0x00, 0x80).with_data(&data);
    assert_eq!(send(&mut c, &change).1, OK);
    assert_eq!(sign(&mut c, 0x9C), StatusWord(0x6982));
    assert_eq!(sign(&mut c, 0x9A), OK);
}

/// SP 800-73-5 Part 1 §5.1 Table 4 leaves the number of unblocks to the issuer; this applet counts none.
#[test]
fn the_pin_can_be_unblocked_any_number_of_times() {
    let mut c = card();
    for round in 0..100 {
        block_pin(&mut c);
        assert_eq!(unblock(&mut c, &PUK, &OLD), OK, "round {round}");
        assert_eq!(c.applet.pin_retries_left(), Some(3));
    }
    assert_eq!(c.applet.puk_retries_left(), Some(3));
}

/// Nothing is kept outside the applet value: one built after another spent its retries starts full.
#[test]
fn a_new_applet_starts_with_full_counters() {
    let mut used = card();
    verify(&mut used, &WRONG);
    unblock(&mut used, &BAD_PUK, &NEW);
    assert_eq!(used.applet.pin_retries_left(), Some(2));
    assert_eq!(used.applet.puk_retries_left(), Some(2));
    let again = card();
    assert_eq!(again.applet.pin_retries_left(), Some(3));
    assert_eq!(again.applet.puk_retries_left(), Some(3));
}
