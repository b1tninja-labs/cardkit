//! Bytes captured from a PIV card through a CCID reader with `USBPcap`, on 2026-12-27. They are not
//! constructed.

use piv_model::{ApplicationProperties, PIV_AID, PIV_RID};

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
