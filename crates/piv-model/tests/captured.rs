//! Bytes captured from a PIV card through a CCID reader with `USBPcap`, on 2026-12-27. They are not
//! constructed.

use piv_model::{
    ApplicationProperties, DataObject, EMPTY_DATA_OBJECT, PIV_AID, PIV_RID, Requirement,
};

/// The data of the card's answer to SELECT of the PIV Card Application, before `90 00`.
const SELECT_RESPONSE: [u8; 24] = [
    0x61, 0x16, 0x4F, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00, 0x79,
    0x07, 0x4F, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08,
];

#[test]
fn the_cards_application_properties_parse() {
    let properties = ApplicationProperties::parse(&SELECT_RESPONSE).unwrap();
    assert_eq!(properties.aid, PIV_AID);
    assert_eq!(properties.authority_aid, PIV_RID);
    assert_eq!(properties.label, None);
    assert_eq!(properties.algorithms, None);

    let mut out = [0; SELECT_RESPONSE.len()];
    assert_eq!(properties.write(&mut out), Ok(SELECT_RESPONSE.len()));
    assert_eq!(out, SELECT_RESPONSE);
}

/// The data of the card's answer to GET DATA of the Card Holder Unique Identifier, before `90 00`. The
/// 16 bytes of the card's GUID (tag `34`) are replaced with zeros; everything else is as captured. This
/// test card leaves the other elements empty.
const CHUID_RESPONSE: [u8; 28] = [
    0x53, 0x1A, 0x30, 0x00, 0x34, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x35, 0x00,
    0x3E, 0x00, 0xFE, 0x00,
];

#[test]
fn the_cards_chuid_has_the_mandatory_elements_of_the_table() {
    assert_eq!(DataObject::Chuid.tag().as_bytes(), [0x5F, 0xC1, 0x02]);
    let mut rest = &CHUID_RESPONSE[2..];
    assert_eq!(usize::from(CHUID_RESPONSE[1]), rest.len());
    let mut sent = Vec::new();
    while let [tag, len, tail @ ..] = rest {
        let element = DataObject::Chuid
            .elements()
            .iter()
            .find(|e| e.tag == u16::from(*tag))
            .unwrap();
        assert!(u16::from(*len) <= element.max_bytes);
        sent.push(element.tag);
        rest = &tail[usize::from(*len)..];
    }
    let mandatory: Vec<u16> = DataObject::Chuid
        .elements()
        .iter()
        .filter(|e| e.presence == Requirement::Mandatory)
        .map(|e| e.tag)
        .collect();
    assert_eq!(sent, mandatory);
}

#[test]
fn the_cards_empty_certificate_object_is_the_crates_empty_object() {
    // The card's data for the PIV Authentication certificate, which it does not hold, before `90 00`.
    assert_eq!(DataObject::PivAuthCert.tag().as_bytes(), [0x5F, 0xC1, 0x05]);
    assert_eq!([0x53, 0x00], EMPTY_DATA_OBJECT);
}
