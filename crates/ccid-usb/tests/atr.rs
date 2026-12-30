//! `Reader::power_on_atr`: the reader's answer to `IccPowerOn` parsed as an Answer-to-Reset with
//! `apdu_core::Atr` (ISO/IEC 7816-3:2006 §8). Every message is `constructed` (CCID 1.1 has no hex
//! dump); the ATR `3B 80 80 01 01` is a two-protocol card answer assembled from §8.2: `TS` 3Bh,
//! `T0` 80h (`TD1` follows, no historical bytes), `TD1` 80h (`TD2` follows, T=0), `TD2` 01h (T=1),
//! `TCK` 01h, so that `T0 ^ TD1 ^ TD2 ^ TCK` is 00h (§8.2.5).

mod common;

use apdu_core::AtrError;
use ccid_usb::proto::{ErrorKind, PowerSelect};
use ccid_usb::{Error, Reader};
use common::{Script, Step, blob, data_block, h};

const POWER_ON: &str = "62 00 00 00 00 00 00 00 00 00";

fn reader(steps: Vec<Step>, scratch: &mut [u8]) -> Reader<'_, Script> {
    Reader::from_configuration(Script::new(steps), &blob(), scratch).unwrap()
}

#[test]
fn the_atr_that_power_on_returns_is_parsed_into_its_structure() {
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(h(POWER_ON)),
            Step::In(data_block(0, 0, 0x00, 0, 0, &h("3B 80 80 01 01"))),
        ],
        &mut scratch,
    );
    let mut buf = [0u8; 33];
    let atr = r.power_on_atr(PowerSelect::Automatic, &mut buf).unwrap();
    assert_eq!(atr.first_protocol(), 0, "TD1 names T=0");
    assert_eq!(atr.groups().len(), 2, "TD1 and TD2 are the two groups");
    // the offered protocols are T=0 and T=1 (§8.2.3), which is why TCK is present (§8.2.5)
    assert!(atr.protocols().contains(0) && atr.protocols().contains(1));
    assert!(!atr.protocols().contains(2));
    assert_eq!(atr.tck(), Some(0x01));
    r.usb().finish();
}

#[test]
fn an_atr_the_standard_refuses_is_an_error_that_keeps_the_bytes_and_the_length() {
    // constructed: the check byte is wrong (01h became 02h): T0 ^ TD1 ^ TD2 ^ TCK = 03h, §8.2.5
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(h(POWER_ON)),
            Step::In(data_block(0, 0, 0x00, 0, 0, &h("3B 80 80 01 02"))),
        ],
        &mut scratch,
    );
    let mut buf = [0u8; 33];
    assert_eq!(
        r.power_on_atr(PowerSelect::Automatic, &mut buf)
            .unwrap_err(),
        Error::AtrNotParsed {
            error: AtrError::BadCheck,
            len: 5
        }
    );
    assert_eq!(&buf[..5], &h("3B 80 80 01 02"), "the bytes stay available");
    r.usb().finish();
}

#[test]
fn an_atr_that_starts_with_neither_3b_nor_3f_is_refused() {
    // constructed: TS 00h, §8.1
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(h(POWER_ON)),
            Step::In(data_block(0, 0, 0x00, 0, 0, &h("00 00"))),
        ],
        &mut scratch,
    );
    let mut buf = [0u8; 33];
    assert_eq!(
        r.power_on_atr(PowerSelect::Automatic, &mut buf)
            .unwrap_err(),
        Error::AtrNotParsed {
            error: AtrError::BadInitialByte { ts: 0 },
            len: 2
        }
    );
}

#[test]
fn a_failed_power_on_is_the_command_failure_and_not_an_atr_error() {
    // constructed: ICC_MUTE (FEh) with bStatus 41h (ICC present and inactive, failed)
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(h(POWER_ON)),
            Step::In(data_block(0, 0, 0x41, 0xFE, 0, &[])),
        ],
        &mut scratch,
    );
    let mut buf = [0u8; 33];
    assert!(matches!(
        r.power_on_atr(PowerSelect::Automatic, &mut buf),
        Err(Error::CommandFailed {
            kind: ErrorKind::IccMute,
            ..
        })
    ));
}

#[test]
fn an_atr_larger_than_the_buffer_is_still_a_response_error() {
    let mut scratch = [0u8; 300];
    let mut r = reader(
        vec![
            Step::Out(h(POWER_ON)),
            Step::In(data_block(0, 0, 0x00, 0, 0, &h("3B 80 80 01 01"))),
        ],
        &mut scratch,
    );
    let mut buf = [0u8; 4];
    assert_eq!(
        r.power_on_atr(PowerSelect::Automatic, &mut buf)
            .unwrap_err(),
        Error::ResponseTooLarge {
            needed: 5,
            capacity: 4
        }
    );
}
