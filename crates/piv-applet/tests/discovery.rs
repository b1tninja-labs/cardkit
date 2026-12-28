//! GET DATA of the Discovery Object, tag `7E`.
//!
//! The command bytes are CONSTRUCTED from the syntax of SP 800-73-5 Part 2 §3.1.2 and the object from the
//! encoding of Part 1 §3.3.2 with the policy bytes `40 00`; the PIN `000000` and the other values are
//! constructed.

mod common;

use core::ops::Range;

use apdu_core::{Command, StatusWord};
use common::{Card, get_data, select, send};
use piv_applet::{
    DISCOVERY_OBJECT, KeyBackend, MAX_RESPONSE_LEN, NoKeys, ObjectStore, PivApplet, StoreError,
};
use piv_model::{DataObject, PIV_AID, PinUsagePolicy};

const PIN: &[u8] = b"000000";
const RIGHT: [u8; 8] = *b"000000\xFF\xFF";
const OK: StatusWord = StatusWord(0x9000);
const NOT_FOUND: StatusWord = StatusWord(0x6A82);

/// `5C 01 7E`, so that Lc is `03`.
const DISCOVERY: [u8; 3] = [0x5C, 0x01, 0x7E];

/// CONSTRUCTED from Part 1 §3.3.2: `7E 12`, `4F 0B` and the AID, `5F 2F 02 40 00`.
const EXPECTED: [u8; 20] = [
    0x7E, 0x12, 0x4F, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x5F,
    0x2F, 0x02, 0x40, 0x00,
];

/// A CONSTRUCTED object that claims what the applet does not do: Global PIN, OCC and VCI.
const FALSE_CLAIM: [u8; 5] = [0x5F, 0x2F, 0x02, 0x7C, 0x20];

fn selected<B: KeyBackend, S: ObjectStore>(applet: PivApplet<'_, B, S>) -> Card<'_, B, S> {
    let mut c = Card {
        applet,
        sent: Vec::new(),
    };
    assert_eq!(send(&mut c, &select(&PIV_AID)).1, OK);
    c
}

fn with_pin() -> PivApplet<'static> {
    PivApplet::new().with_pin(PIN, 3).unwrap()
}

fn read<B: KeyBackend, S: ObjectStore>(c: &mut Card<'_, B, S>) -> (Vec<u8>, StatusWord) {
    send(c, &get_data(&DISCOVERY))
}

#[test]
fn the_discovery_object_is_its_own_7e_tlv_with_no_verify() {
    let mut c = selected(with_pin().with_discovery());
    let mut out = [0; MAX_RESPONSE_LEN];
    let command = [0x00, 0xCB, 0x3F, 0xFF, 0x03, 0x5C, 0x01, 0x7E, 0x00];
    let n = c.applet.process(&command, &mut out).unwrap();
    assert_eq!(out[..n - 2], EXPECTED);
    assert_eq!(out[n - 2..n], [0x90, 0x00]);
    assert_eq!(DISCOVERY_OBJECT, EXPECTED);
    assert!(!c.applet.is_pin_verified());
}

#[test]
fn without_with_discovery_it_is_6a82_whatever_is_configured() {
    let values: [(DataObject, &[u8]); 1] = [(DataObject::Discovery, &FALSE_CLAIM)];
    let mut c = selected(
        with_pin()
            .with_objects(&values)
            .unwrap()
            .with_empty_objects(&[DataObject::Discovery]),
    );
    assert_eq!(read(&mut c), (vec![], NOT_FOUND));
}

#[test]
fn without_a_pin_it_is_6a82() {
    let mut c = selected(PivApplet::new().with_discovery());
    assert_eq!(read(&mut c), (vec![], NOT_FOUND));
}

#[test]
fn the_order_of_the_pin_and_the_discovery_object_does_not_matter() {
    let mut c = selected(PivApplet::new().with_discovery().with_pin(PIN, 3).unwrap());
    assert_eq!(read(&mut c), (EXPECTED.to_vec(), OK));
}

/// A store that claims to hold a value for every object.
struct Claims;

impl ObjectStore for Claims {
    fn get(&self, _: DataObject) -> Option<&[u8]> {
        Some(&FALSE_CLAIM)
    }

    fn staging(&mut self) -> &mut [u8] {
        &mut []
    }

    fn commit(&mut self, _: DataObject, _: Range<usize>) -> Result<(), StoreError> {
        Err(StoreError::Unsupported)
    }
}

#[test]
fn neither_a_configured_value_nor_a_stored_one_replaces_it() {
    let values: [(DataObject, &[u8]); 1] = [(DataObject::Discovery, &FALSE_CLAIM)];
    let applet = with_pin()
        .with_discovery()
        .with_objects(&values)
        .unwrap()
        .with_store(Claims);
    assert_eq!(read(&mut selected(applet)), (EXPECTED.to_vec(), OK));
}

#[test]
fn a_backend_given_afterwards_keeps_it() {
    let applet = with_pin().with_discovery().with_backend(NoKeys);
    assert_eq!(read(&mut selected(applet)), (EXPECTED.to_vec(), OK));
}

#[test]
fn a_short_le_is_6c14() {
    let mut c = selected(with_pin().with_discovery());
    let mut out = [0; MAX_RESPONSE_LEN];
    let command = [0x00, 0xCB, 0x3F, 0xFF, 0x03, 0x5C, 0x01, 0x7E, 0x13];
    let n = c.applet.process(&command, &mut out).unwrap();
    assert_eq!(out[..n], [0x6C, 0x14]);
}

#[test]
fn the_policy_names_the_application_pin_alone_and_verify_agrees() {
    let mut c = selected(with_pin().with_discovery());
    let (object, _) = read(&mut c);
    let policy = PinUsagePolicy::from_bytes([object[18], object[19]]).unwrap();
    assert!(policy.app_pin_satisfies_acr());
    assert!(!policy.global_pin() && !policy.occ() && !policy.vci_implemented());
    for reference in [0x00, 0x96, 0x97, 0x98] {
        let cmd = Command::new(0x00, 0x20, 0x00, reference).with_data(&RIGHT);
        assert_eq!(send(&mut c, &cmd).1, StatusWord(0x6A88), "{reference:02X}");
    }
    let cmd = Command::new(0x00, 0x20, 0x00, 0x80).with_data(&RIGHT);
    assert_eq!(send(&mut c, &cmd).1, OK);
}

#[test]
fn the_bit_group_template_is_not_served() {
    let values: [(DataObject, &[u8]); 1] = [(DataObject::BitGroupTemplate, &[0x02, 0x01, 0x00])];
    let mut c = selected(with_pin().with_discovery().with_objects(&values).unwrap());
    let reply = send(&mut c, &get_data(&[0x5C, 0x02, 0x7F, 0x61]));
    assert_eq!(reply, (vec![], NOT_FOUND));
}
