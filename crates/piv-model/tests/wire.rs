//! Identifiers, tags, `CertInfo`, PIN encoding and command headers. `APDU`s are assembled here from the
//! crate's constants only to check the constants; the crate builds no APDU.

use piv_model::header::{
    CHANGE_LC, CLA_PLAIN, DATA_P1, DATA_P2, GENERATE_P1, INS_CHANGE_REFERENCE_DATA, INS_GET_DATA,
    INS_GET_RESPONSE, INS_SELECT, INS_VERIFY, LE_MAX, RESET_RETRY_P2, SELECT_P1, SELECT_P2,
    VERIFY_LC_PIN, VERIFY_P1_COMPARE, VERIFY_P1_RESET,
};
use piv_model::{
    AlgorithmId, AuthRef, CertInfo, CertInfoError, DATA_MODEL_NUMBER, DATA_MODEL_VERSION,
    DISCOVERY_AID_LEN, DataObject, EMPTY_DATA_OBJECT, KeyRef, MechanismId, PIN_MAX_LEN,
    PIN_MIN_LEN, PIN_PAD_BYTE, PIV_AID, PIV_AID_TRUNCATED, PIV_RID, PinError, PinUsagePolicy,
    PolicyError, pad_pin, tag,
};

fn get_data_apdu(o: DataObject) -> Vec<u8> {
    let t = o.tag();
    let mut v = vec![
        CLA_PLAIN,
        INS_GET_DATA,
        DATA_P1,
        DATA_P2,
        t.tag_list_lc(),
        tag::TAG_LIST,
    ];
    v.push(u8::try_from(t.as_bytes().len()).unwrap());
    v.extend_from_slice(t.as_bytes());
    v.push(LE_MAX);
    v
}

fn select_apdu(aid: &[u8]) -> Vec<u8> {
    let mut v = vec![
        CLA_PLAIN,
        INS_SELECT,
        SELECT_P1,
        SELECT_P2,
        u8::try_from(aid.len()).unwrap(),
    ];
    v.extend_from_slice(aid);
    v.push(LE_MAX);
    v
}

/// Vector 1, from the standard (Part 1 §2.2).
#[test]
fn aid_rid_and_truncated_aid() {
    assert_eq!(
        PIV_AID,
        [
            0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00
        ]
    );
    assert_eq!(PIV_AID.len(), 11);
    assert_eq!(
        PIV_AID_TRUNCATED,
        [0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00]
    );
    assert_eq!(PIV_AID_TRUNCATED.len(), 9);
    assert_eq!(PIV_RID, [0xA0, 0x00, 0x00, 0x03, 0x08]);
    assert_eq!(&PIV_AID[..5], &PIV_RID);
    // the truncated AID is the AID without the two-byte version 01 00
    assert_eq!(&PIV_AID[..9], &PIV_AID_TRUNCATED);
    assert_eq!(&PIV_AID[9..], &[0x01, 0x00]);
    // the PIX application part 00 00 10 00 is not the version
    assert_eq!(&PIV_AID[5..9], &[0x00, 0x00, 0x10, 0x00]);
}

/// Vector 2, from the standard (Part 1 §3.3.2: `4F 0B A0 00 00 03 08 00 00 10 00 01 00`; Table 19's
/// "12" is not the length).
#[test]
fn discovery_aid_element_is_4f_0b_and_the_aid() {
    let mut element = vec![tag::discovery::AID, DISCOVERY_AID_LEN];
    element.extend_from_slice(&PIV_AID);
    assert_eq!(
        element,
        [
            0x4F, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00
        ]
    );
    assert_eq!(usize::from(DISCOVERY_AID_LEN), PIV_AID.len());
    // whole Discovery Object: 7E 12 { 4F 0B <AID> } { 5F 2F 02 xx yy }
    assert_eq!(element.len() + 5, 0x12);
    assert_eq!(tag::discovery::PIN_USAGE_POLICY, 0x5F2F);
}

#[test]
fn data_model_numbers() {
    // Part 1 §3.1.1 and Appendix A.
    assert_eq!(DATA_MODEL_NUMBER, 0x10);
    assert_eq!(DATA_MODEL_VERSION, 0x01);
    assert_eq!(tag::ccc::REGISTERED_DATA_MODEL, 0xF5);
}

/// Vector 20: the element order is from the standard (Part 1 Appendix A: cards return the TLV elements
/// in the order listed; Tables 11, 16 to 18 list 70, 71, FE); the byte string is constructed.
#[test]
fn certificate_object_tags_in_order() {
    assert_eq!(tag::CERT, 0x70);
    assert_eq!(tag::CERT_INFO, 0x71);
    assert_eq!(tag::MSCUID, 0x72);
    assert_eq!(tag::ERROR_DETECTION, 0xFE);
    let mut inner = vec![
        tag::CERT,
        0x03,
        0xAA,
        0xBB,
        0xCC,
        tag::CERT_INFO,
        0x01,
        0x01,
    ];
    inner.extend_from_slice(&[tag::ERROR_DETECTION, 0x00]);
    let mut obj = vec![tag::DATA_WRAPPER, u8::try_from(inner.len()).unwrap()];
    obj.extend(inner);
    assert_eq!(obj[0], 0x53);
    assert_eq!(obj[2], 0x70);
    assert_eq!(obj[7], 0x71);
    assert_eq!(obj[obj.len() - 2], 0xFE);
    // inner tag values of the other common objects, as literals
    assert_eq!(tag::chuid::FASC_N, 0x30);
    assert_eq!(tag::chuid::GUID, 0x34);
    assert_eq!(tag::chuid::EXPIRATION_DATE, 0x35);
    assert_eq!(tag::chuid::CARDHOLDER_UUID, 0x36);
    assert_eq!(tag::chuid::ISSUER_ASYMMETRIC_SIGNATURE, 0x3E);
    assert_eq!(tag::ccc::CARD_IDENTIFIER, 0xF0);
    assert_eq!(tag::ccc::NEXT_CCC, 0xFD);
    assert_eq!(tag::biometric::IMAGE_DATA, 0xBC);
    assert_eq!(tag::security_object::SECURITY_OBJECT, 0xBB);
    assert_eq!(tag::key_history::OFF_CARD_CERT_URL, 0xF3);
    assert_eq!(tag::bit_group::TEMPLATE, 0x7F61);
    assert_eq!(tag::bit_group::BIT, 0x7F60);
    assert_eq!(tag::smcs::INTERMEDIATE_CVC, 0x7F21);
    assert_eq!(tag::pairing::PAIRING_CODE, 0x99);
    assert_eq!(tag::printed_info::EXPIRATION_DATE, 0x04);
    // the 7F61 and 7E tags used inside objects agree with the object table
    assert_eq!(DataObject::BitGroupTemplate.tag().as_bytes(), &[0x7F, 0x61]);
    assert_eq!(DataObject::Discovery.tag().as_bytes(), &[0x7E]);
}

/// Vector 21, constructed from Part 1 §4.1.1 and Part 2 §3.1.2: an empty object is tag 53, length 0.
#[test]
fn empty_object_is_53_00() {
    assert_eq!(EMPTY_DATA_OBJECT, [0x53, 0x00]);
    assert_eq!(EMPTY_DATA_OBJECT[0], tag::DATA_WRAPPER);
}

/// Vector 19: 0x00 and 0x01 from the standard (Part 1 Appendix A after Table 40); the rejected values
/// are constructed.
#[test]
fn cert_info_accepts_only_00_and_01() {
    assert_eq!(CertInfo::from_byte(0x00), Ok(CertInfo::UNCOMPRESSED));
    assert_eq!(CertInfo::from_byte(0x01), Ok(CertInfo::GZIP));
    assert!(!CertInfo::UNCOMPRESSED.is_gzip());
    assert!(CertInfo::GZIP.is_gzip());
    for bad in [0x02, 0x03, 0x04, 0x80, 0xFF] {
        assert_eq!(
            CertInfo::from_byte(bad),
            Err(CertInfoError::ReservedBitsSet(bad)),
            "{bad:#04X}"
        );
    }
    // `71 01 01` is tag 71, length 1, gzip
    assert_eq!(
        CertInfo::from_value(&[0x01]).map(CertInfo::is_gzip),
        Ok(true)
    );
    assert_eq!(
        CertInfo::from_value(&[]),
        Err(CertInfoError::WrongLength(0))
    );
    assert_eq!(
        CertInfo::from_value(&[0x00, 0x00]),
        Err(CertInfoError::WrongLength(2))
    );
    assert_eq!(CertInfo::GZIP.byte(), 0x01);
}

/// Vector 22: the bit meanings are from the standard (Part 1 §3.3.2); the example bytes are
/// constructed.
#[test]
fn pin_usage_policy_bits() {
    for bad in [0x80, 0x40 | 0x80, 0x41, 0x42, 0x43, 0xC0] {
        assert_eq!(
            PinUsagePolicy::from_bytes([bad, 0x00]),
            Err(PolicyError::ReservedBitsSet(bad)),
            "{bad:#04X}"
        );
    }
    let p = PinUsagePolicy::from_bytes([0x40, 0x00]).unwrap();
    assert!(p.app_pin_satisfies_acr());
    assert!(!p.global_pin());
    assert!(!p.occ());
    assert!(!p.vci_implemented());
    assert!(!p.vci_without_pairing_code());

    // 0x68 = b7 (app PIN), b6 (Global PIN), b4 (VCI); b3 = 0 so the pairing code is required.
    let p = PinUsagePolicy::from_bytes([0x68, 0x10]).unwrap();
    assert!(p.app_pin_satisfies_acr());
    assert!(p.global_pin());
    assert!(!p.occ());
    assert!(p.vci_implemented());
    assert!(!p.vci_without_pairing_code());
    assert_eq!(p.bytes(), [0x68, 0x10]);
    assert!(p.first_byte_in_table_1());

    // 0x5C = b7, b5 (OCC), b4 (VCI), b3 (no pairing code needed)
    let p = PinUsagePolicy::from_bytes([0x5C, 0x00]).unwrap();
    assert!(p.occ());
    assert!(p.vci_implemented());
    assert!(p.vci_without_pairing_code());
    assert!(!p.global_pin());

    // accepted by the reserved-bit rule but not a row of Table 1 (b3 without b4)
    let odd = PinUsagePolicy::from_bytes([0x44, 0x00]).unwrap();
    assert!(!odd.first_byte_in_table_1());
}

/// Vector 23, from the standard (Part 2 §2.4.3).
#[test]
fn pin_is_padded_with_ff_to_eight_bytes() {
    assert_eq!(
        pad_pin(b"123456"),
        Ok([0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0xFF, 0xFF])
    );
    assert_eq!(PIN_PAD_BYTE, 0xFF);
    assert_eq!((PIN_MIN_LEN, PIN_MAX_LEN), (6, 8));
    assert_eq!(
        pad_pin(b"1234567"),
        Ok([0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0xFF])
    );
    assert_eq!(pad_pin(b"12345"), Err(PinError::Length(5)));
    assert_eq!(pad_pin(b"123456789"), Err(PinError::Length(9)));
    assert_eq!(pad_pin(b"12 456"), Err(PinError::NotDigit));
}

/// Vector 24, constructed from Part 2 §3.2.1 (command syntax) and the no-data form of the same section.
#[test]
fn verify_header_for_the_application_pin() {
    let pin = pad_pin(b"123456").unwrap();
    let mut apdu = vec![
        CLA_PLAIN,
        INS_VERIFY,
        VERIFY_P1_COMPARE,
        AuthRef::PIN.value(),
        VERIFY_LC_PIN,
    ];
    apdu.extend_from_slice(&pin);
    assert_eq!(
        apdu,
        [
            0x00, 0x20, 0x00, 0x80, 0x08, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0xFF, 0xFF
        ]
    );
    // retries-left query: no Lc, no data
    assert_eq!(
        [
            CLA_PLAIN,
            INS_VERIFY,
            VERIFY_P1_COMPARE,
            AuthRef::PIN.value()
        ],
        [0x00, 0x20, 0x00, 0x80]
    );
    assert_eq!(VERIFY_P1_RESET, 0xFF);
}

/// Vector 25, constructed from Part 2 §3.1.2 and footnote 6 (the first form is also the card trace in
/// the `piv-card` tests, which was not consulted here).
#[test]
fn get_data_headers() {
    assert_eq!(
        get_data_apdu(DataObject::CardAuthCert),
        [
            0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x01, 0x00
        ]
    );
    assert_eq!(
        get_data_apdu(DataObject::Discovery),
        [0x00, 0xCB, 0x3F, 0xFF, 0x03, 0x5C, 0x01, 0x7E, 0x00]
    );
    assert_eq!(
        get_data_apdu(DataObject::BitGroupTemplate),
        [0x00, 0xCB, 0x3F, 0xFF, 0x04, 0x5C, 0x02, 0x7F, 0x61, 0x00]
    );
}

/// Vector 26, constructed from Part 2 §3.1.1.
#[test]
fn select_headers() {
    assert_eq!(
        select_apdu(&PIV_AID),
        [
            0x00, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00,
            0x01, 0x00, 0x00
        ]
    );
    assert_eq!(
        select_apdu(&PIV_AID_TRUNCATED),
        [
            0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00,
            0x00
        ]
    );
}

#[test]
fn other_header_bytes() {
    assert_eq!(INS_CHANGE_REFERENCE_DATA, 0x24);
    assert_eq!(CHANGE_LC, 0x10);
    assert_eq!(RESET_RETRY_P2, 0x80);
    assert_eq!(GENERATE_P1, 0x00);
    assert_eq!(INS_GET_RESPONSE, 0xC0);
    assert_eq!(piv_model::header::CLA_CHAINING, 0x10);
    assert_eq!(piv_model::header::CLA_SM, 0x0C);
    assert_eq!(piv_model::header::CLA_SM_CHAINING, 0x1C);
}

/// Vector 27, from the standard (Part 2 §3.3.2, Table 13): tag 86 length 65 for P-256 and 97 for P-384,
/// the `04` prefix counted once.
#[test]
fn generate_ec_response_point_tag_and_length() {
    assert_eq!(tag::EC_POINT, 0x86);
    assert_eq!(tag::PUBLIC_KEY_TEMPLATE, 0x7F49);
    assert_eq!(tag::RSA_MODULUS, 0x81);
    assert_eq!(tag::RSA_PUBLIC_EXPONENT, 0x82);
    assert_eq!(tag::ALGORITHM_TEMPLATE, 0xAC);
    assert_eq!(tag::MECHANISM_IDENTIFIER, 0x80);
    assert_eq!(tag::MECHANISM_PARAMETER, 0x81);
    let l256 = AlgorithmId::EccP256.ec_point_len().unwrap();
    let l384 = AlgorithmId::EccP384.ec_point_len().unwrap();
    assert_eq!((l256, l384), (65, 97));
    assert_eq!(
        l256,
        1 + 2 * AlgorithmId::EccP256.ec_coordinate_len().unwrap()
    );
    assert_eq!(
        l384,
        1 + 2 * AlgorithmId::EccP384.ec_coordinate_len().unwrap()
    );
}

/// Vector 28, from the standard (Part 2 Appendix A.5.2.1.1): ECDH on 9D, P-256 is
/// `00 87 11 9D Lc 7C L1 { 82 00 85 L2 { 04 || X || Y } }` with L2 = 65 and a 32-byte shared secret.
/// The point goes in tag 85, not 81. The same operation is what "Exponentiation" refers to and what
/// 9A, 9C and 9E must refuse.
#[test]
fn ecdh_on_9d_uses_p1_11_p2_9d_and_tag_85() {
    assert_eq!(MechanismId::EccP256.byte(), 0x11);
    assert_eq!(AlgorithmId::EccP256.byte(), 0x11);
    assert_eq!(KeyRef::KEY_MANAGEMENT.value(), 0x9D);
    assert_eq!(tag::EXPONENTIATION, 0x85);
    assert_ne!(tag::EXPONENTIATION, tag::CHALLENGE);
    assert_eq!(tag::DYN_AUTH_TEMPLATE, 0x7C);
    assert_eq!(tag::RESPONSE, 0x82);
    assert_eq!(tag::WITNESS, 0x80);
    let point = AlgorithmId::EccP256.ec_point_len().unwrap();
    let data = {
        let mut inner = vec![
            tag::RESPONSE,
            0x00,
            tag::EXPONENTIATION,
            u8::try_from(point).unwrap(),
        ];
        inner.resize(inner.len() + point, 0x04);
        let mut d = vec![tag::DYN_AUTH_TEMPLATE, u8::try_from(inner.len()).unwrap()];
        d.extend(inner);
        d
    };
    assert_eq!(data[0], 0x7C);
    assert_eq!(data[4], 0x85);
    assert_eq!(data[5], 65);
    assert_eq!(usize::from(data[1]), data.len() - 2);
    // the shared secret Z is one coordinate long
    assert_eq!(AlgorithmId::EccP256.ec_coordinate_len(), Some(32));
}

/// Part 1 Table 1, transcribed cell by cell. The check marks are Wingdings glyphs (U+F0FC) that the text
/// extraction drops; they were read from the PDF with a text-run extractor (`pypdf` visitor) by their x
/// position: 174 PIV Card Application PIN, 260 Global PIN, 312 OCC, 357 VCI, 413 Pairing Code Required.
/// The transcription (not the code) is the oracle here, and the bit meanings of §3.3.2 give the same
/// answer for every row.
#[test]
fn table_1_every_row_and_every_check_mark() {
    // (value, PIV Card Application PIN, Global PIN, OCC, VCI, Pairing Code Required)
    let rows: [(u8, [bool; 5]); 12] = [
        (0x40, [true, false, false, false, false]),
        (0x48, [true, false, false, true, true]),
        (0x4C, [true, false, false, true, false]),
        (0x50, [true, false, true, false, false]),
        (0x58, [true, false, true, true, true]),
        (0x5C, [true, false, true, true, false]),
        (0x60, [true, true, false, false, false]),
        (0x68, [true, true, false, true, true]),
        (0x6C, [true, true, false, true, false]),
        (0x70, [true, true, true, false, false]),
        (0x78, [true, true, true, true, true]),
        (0x7C, [true, true, true, true, false]),
    ];
    for (v, [pin, global, occ, vci, pairing]) in rows {
        let p = PinUsagePolicy::from_bytes([v, 0x00]).unwrap();
        assert!(p.first_byte_in_table_1(), "{v:#04X}");
        assert_eq!(p.app_pin_satisfies_acr(), pin, "{v:#04X} PIN");
        assert_eq!(p.global_pin(), global, "{v:#04X} Global PIN");
        assert_eq!(p.occ(), occ, "{v:#04X} OCC");
        assert_eq!(p.vci_implemented(), vci, "{v:#04X} VCI");
        assert_eq!(p.pairing_code_required(), pairing, "{v:#04X} pairing");
    }
    // No other first byte is a row of the table.
    for v in 0..=255u8 {
        let listed = rows.iter().any(|(r, _)| *r == v);
        if let Ok(p) = PinUsagePolicy::from_bytes([v, 0x00]) {
            assert_eq!(p.first_byte_in_table_1(), listed, "{v:#04X}");
        } else {
            assert!(!listed, "{v:#04X}");
        }
    }
}
