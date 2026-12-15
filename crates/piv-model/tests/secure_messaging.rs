//! SP 800-73-5 Part 2 §4: the constants of secure messaging. Oracles are transcriptions from the raw
//! (`pdftotext -raw`) text of Tables 17 to 21 and §4.1.6, §4.1.7, §4.2.1 to §4.2.6. Cross-checks marked
//! "constructed" are arithmetic over the table, not statements of the standard.

use piv_model::secure_messaging::*;
use piv_model::{AlgorithmId, KeyRef, tag};

/// Table 18, column by column: (suite, identifier, strength, session key bytes, curve, hash, nonce).
#[test]
fn table_18_cipher_suites() {
    let cs2 = CipherSuite::Cs2;
    let cs7 = CipherSuite::Cs7;
    assert_eq!(cs2.algorithm_id().byte(), 0x27);
    assert_eq!(cs7.algorithm_id().byte(), 0x2E);
    assert_eq!(cs2.channel_strength_bits(), 128);
    assert_eq!(cs7.channel_strength_bits(), 192);
    assert_eq!(cs2.session_key_len(), 16); // AES 128
    assert_eq!(cs7.session_key_len(), 32); // AES 256
    assert_eq!(cs2.curve(), AlgorithmId::EccP256);
    assert_eq!(cs7.curve(), AlgorithmId::EccP384);
    assert_eq!(cs2.hash(), Hash::Sha256);
    assert_eq!(cs7.hash(), Hash::Sha384);
    assert_eq!(cs2.nonce_len(), 16);
    assert_eq!(cs7.nonce_len(), 24);
    // §4.1.6: len is 512 bits for CS2 and 1024 bits for CS7.
    assert_eq!(cs2.kdf_output_bits(), 512);
    assert_eq!(cs7.kdf_output_bits(), 1024);
}

#[test]
fn from_algorithm_id_is_the_inverse_and_rejects_every_other_identifier() {
    for s in CipherSuite::ALL {
        assert_eq!(CipherSuite::from_algorithm_id(s.algorithm_id()), Some(s));
    }
    let mut accepted = 0;
    for b in 0..=255u8 {
        if let Some(id) = AlgorithmId::from_byte(b) {
            if CipherSuite::from_algorithm_id(id).is_some() {
                accepted += 1;
            }
        }
    }
    assert_eq!(accepted, 2);
}

/// Constructed: four session keys (SKCFRM, SKMAC, SKRMAC, SKENC, Table 18) make up the derived keying
/// material of §4.1.6, so 4 * key bits = len. The standard does not state this relation.
#[test]
fn constructed_four_session_keys_fill_the_kdf_output() {
    for s in CipherSuite::ALL {
        assert_eq!(
            4 * s.session_key_len() * 8,
            usize::from(s.kdf_output_bits()),
            "{s:?}"
        );
    }
}

/// The key establishment command is GENERAL AUTHENTICATE with P1 the suite and P2 `04` (§4.1.8).
#[test]
fn key_establishment_header_pieces() {
    use piv_model::header::INS_GENERAL_AUTHENTICATE;
    assert_eq!(INS_GENERAL_AUTHENTICATE, 0x87);
    assert_eq!(KeyRef::SECURE_MESSAGING.value(), 0x04);
    assert_eq!(CONTROL_BYTE_HOST, 0x00);
    assert_eq!(tag::DYN_AUTH_TEMPLATE, 0x7C);
    assert_eq!((IDS_LEN, GUID_LEN, AUTH_CRYPTOGRAM_LEN), (8, 16, 16));
    assert_eq!(&KEY_CONFIRMATION_LABEL, b"KC_1_V");
}

/// Table 21.
#[test]
fn table_21_secure_messaging_tags() {
    assert_eq!(
        [TAG_ENCRYPTED_DATA, TAG_MAC, TAG_LE, TAG_STATUS],
        [0x87, 0x8E, 0x97, 0x99]
    );
}

/// §4.2 to §4.2.6: counters, padding, header and TLV lengths.
#[test]
fn framing_constants_of_section_4_2() {
    assert_eq!(BLOCK_LEN, 16);
    assert_eq!(INITIAL_MCV, [0u8; 16]);
    let mut ctr = [0u8; 16];
    ctr[15] = 1;
    assert_eq!(INITIAL_ENCRYPTION_COUNTER, ctr);
    // the response IV starts from the same counter with the top byte '80'
    let mut resp = INITIAL_ENCRYPTION_COUNTER;
    resp[0] = RESPONSE_COUNTER_MSB;
    assert_eq!(
        resp,
        [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        "'80 00 .. 00 01', §4.2.2"
    );
    assert_eq!((PADDING_BYTE, PADDING_INDICATOR), (0x80, 0x01));
    assert_eq!(MAC_CLA, 0x0C);
    assert_eq!(MAC_HEADER_PADDING.len(), 12);
    assert_eq!(MAC_HEADER_PADDING[0], 0x80);
    assert!(MAC_HEADER_PADDING[1..].iter().all(|&b| b == 0));
    // CLA INS P1 P2 plus twelve bytes of padding fill one 16-byte block
    assert_eq!(4 + MAC_HEADER_PADDING.len(), BLOCK_LEN);
    assert_eq!(MAC_TRUNCATED_LEN, 8);
    // `8E 08` + 8 bytes, `97 01 00`, `99 02` SW1 SW2
    assert_eq!(MAC_TLV_LEN, 2 + MAC_TRUNCATED_LEN);
    assert_eq!(LE_TLV_LEN, 3);
    assert_eq!(STATUS_TLV_LEN, 4);
    assert_eq!(SM_COMMAND_LE, 0x00);
}

/// Tables 19 and 20.
#[test]
fn tables_19_and_20_certificate_formats() {
    assert_eq!(CVC_TAG, 0x7F21);
    assert_eq!(piv_model::tag::smcs::INTERMEDIATE_CVC, CVC_TAG);
    assert_eq!(CVC_TAGS, [0x5F29, 0x42, 0x5F20, 0x7F49, 0x5F4C, 0x5F37]);
    assert_eq!(CVC_TAGS[3], tag::PUBLIC_KEY_TEMPLATE);
    assert_eq!(CVC_PROFILE_IDENTIFIER, 0x80);
    assert_eq!(CVC_IIN_LEN, 8);
    assert_eq!(CvcKind::Card.subject_identifier_len(), 16);
    assert_eq!(CvcKind::Intermediate.subject_identifier_len(), 8);
    assert_eq!(CvcKind::Card.role_identifier(), 0x00);
    assert_eq!(CvcKind::Intermediate.role_identifier(), 0x12);
    assert_eq!(
        OID_ECDH_P256,
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
    );
    assert_eq!(OID_ECDH_P384, [0x2B, 0x81, 0x04, 0x00, 0x22]);
    assert_eq!(
        card_cvc_signature_oid(CipherSuite::Cs2),
        "1.2.840.10045.4.3.2"
    );
    assert_eq!(
        card_cvc_signature_oid(CipherSuite::Cs7),
        "1.2.840.10045.4.3.3"
    );
    assert_eq!(INTERMEDIATE_CVC_SIGNATURE_OID, "1.2.840.113549.1.1.11");
}
