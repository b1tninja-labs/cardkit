//! Algorithm identifiers (SP 800-78-5 Tables 9 and 10) and mechanism identifiers (Part 1 Table 6).

use piv_model::{AlgorithmId, Era, Family, KeyRef, KeyRow, MechanismId};

/// Vector 12, from the standard (SP 800-78-5 §6.2, Table 9).
#[test]
fn algorithm_bytes_match_table_9_and_reserved_values_are_rejected() {
    let table = [
        (0x00, AlgorithmId::TripleDesEcb00),
        (0x03, AlgorithmId::TripleDesEcb03),
        (0x05, AlgorithmId::Rsa3072),
        (0x06, AlgorithmId::Rsa1024),
        (0x07, AlgorithmId::Rsa2048),
        (0x08, AlgorithmId::Aes128Ecb),
        (0x0A, AlgorithmId::Aes192Ecb),
        (0x0C, AlgorithmId::Aes256Ecb),
        (0x11, AlgorithmId::EccP256),
        (0x14, AlgorithmId::EccP384),
        (0x27, AlgorithmId::CipherSuite2),
        (0x2E, AlgorithmId::CipherSuite7),
    ];
    for (b, a) in table {
        assert_eq!(AlgorithmId::from_byte(b), Some(a));
        assert_eq!(a.byte(), b);
    }
    // RSA 2048 and RSA 3072 swapped (05 vs 07) is the classic mistake.
    assert_eq!(AlgorithmId::from_byte(0x05).unwrap().key_bits(), Some(3072));
    assert_eq!(AlgorithmId::from_byte(0x07).unwrap().key_bits(), Some(2048));
    for reserved in [0x01, 0x02, 0x04, 0x09, 0x0B, 0x0D, 0x10, 0x12, 0x2F, 0xFF] {
        assert_eq!(AlgorithmId::from_byte(reserved), None, "{reserved:#04X}");
    }
}

/// Vector 13: 65 and 97 are from the standard (Part 2 §3.3.2, Table 13); 48 is the byte length of a 384-bit
/// field element (SP 800-56A Rev. 3 Appendix C.2; SP 800-186 §G.1.3); the RSA modulus lengths are
/// constructed (bits / 8).
#[test]
fn point_lengths_and_modulus_lengths() {
    assert_eq!(AlgorithmId::EccP256.ec_point_len(), Some(65));
    assert_eq!(AlgorithmId::EccP384.ec_point_len(), Some(97));
    // a point is 04 || X || Y, not one coordinate
    assert_eq!(AlgorithmId::EccP256.ec_coordinate_len(), Some(32));
    assert_eq!(AlgorithmId::EccP384.ec_coordinate_len(), Some(48));
    assert_eq!(1 + 2 * 32, 65);
    assert_eq!(1 + 2 * 48, 97);
    assert_eq!(AlgorithmId::Rsa1024.rsa_modulus_len(), Some(128));
    assert_eq!(AlgorithmId::Rsa2048.rsa_modulus_len(), Some(256));
    assert_eq!(AlgorithmId::Rsa3072.rsa_modulus_len(), Some(384));
    assert_eq!(AlgorithmId::Aes128Ecb.rsa_modulus_len(), None);
    assert_eq!(AlgorithmId::Rsa2048.ec_point_len(), None);
}

#[test]
fn families_key_bits_and_deprecation() {
    assert_eq!(AlgorithmId::Rsa2048.family(), Family::Rsa);
    assert_eq!(AlgorithmId::EccP384.family(), Family::Ecc);
    assert_eq!(AlgorithmId::Aes256Ecb.family(), Family::Aes);
    assert_eq!(AlgorithmId::TripleDesEcb03.family(), Family::TripleDes);
    assert_eq!(
        AlgorithmId::CipherSuite7.family(),
        Family::SecureMessagingSuite
    );
    assert_eq!(AlgorithmId::CipherSuite2.key_bits(), None);
    assert_eq!(AlgorithmId::Aes192Ecb.key_bits(), Some(192));
    // SP 800-67r2 (withdrawn) §2, §3.1: three keys of 64 bits each. Table 9 of SP 800-78-5 prints no size.
    assert_eq!(AlgorithmId::TripleDesEcb00.key_bits(), Some(192));
    assert_eq!(AlgorithmId::TripleDesEcb03.key_bits(), Some(192));
    assert_eq!(AlgorithmId::EccP256.key_bits(), Some(256));
    assert!(AlgorithmId::TripleDesEcb00.deprecated());
    assert!(AlgorithmId::TripleDesEcb03.deprecated());
    assert!(!AlgorithmId::Aes128Ecb.deprecated());
}

/// Vector 14, from the standard (SP 800-78-5 §6.3, Table 10).
#[test]
fn table_10_permissions() {
    use Era::{After2030, Through2030};
    let a = |k: KeyRef, alg: AlgorithmId, era| alg.allowed_for(k, era);
    // 9A: RSA 2048 only through 2030, RSA 3072 both.
    assert!(a(KeyRef::PIV_AUTH, AlgorithmId::Rsa2048, Through2030));
    assert!(!a(KeyRef::PIV_AUTH, AlgorithmId::Rsa2048, After2030));
    assert!(a(KeyRef::PIV_AUTH, AlgorithmId::Rsa3072, Through2030));
    assert!(a(KeyRef::PIV_AUTH, AlgorithmId::Rsa3072, After2030));
    // RSA 1024 only on the retired keys 82..95.
    for v in [0x04, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E] {
        let k = KeyRef::new(v).unwrap();
        assert!(!a(k, AlgorithmId::Rsa1024, Through2030), "{v:#04X}");
        assert!(!a(k, AlgorithmId::Rsa1024, After2030), "{v:#04X}");
    }
    for v in 0x82..=0x95u8 {
        let k = KeyRef::new(v).unwrap();
        assert!(a(k, AlgorithmId::Rsa1024, Through2030));
        assert!(a(k, AlgorithmId::Rsa1024, After2030));
        assert!(a(k, AlgorithmId::Rsa2048, After2030));
        assert!(!a(k, AlgorithmId::Aes128Ecb, Through2030));
    }
    // 9B: 3DES only through 2030, AES both.
    assert!(a(KeyRef::ADMIN, AlgorithmId::TripleDesEcb00, Through2030));
    assert!(a(KeyRef::ADMIN, AlgorithmId::TripleDesEcb03, Through2030));
    assert!(!a(KeyRef::ADMIN, AlgorithmId::TripleDesEcb00, After2030));
    assert!(a(KeyRef::ADMIN, AlgorithmId::Aes128Ecb, Through2030));
    assert!(a(KeyRef::ADMIN, AlgorithmId::Aes128Ecb, After2030));
    assert!(!a(KeyRef::ADMIN, AlgorithmId::Rsa2048, Through2030));
    // 04: only the two cipher suites.
    for v in 0..=255u8 {
        if let Some(alg) = AlgorithmId::from_byte(v) {
            let want = matches!(alg, AlgorithmId::CipherSuite2 | AlgorithmId::CipherSuite7);
            assert_eq!(
                a(KeyRef::SECURE_MESSAGING, alg, Through2030),
                want,
                "{v:#04X}"
            );
            assert_eq!(
                a(KeyRef::SECURE_MESSAGING, alg, After2030),
                want,
                "{v:#04X}"
            );
            // and the suites are allowed for no other key
            if want {
                for k in [
                    KeyRef::PIV_AUTH,
                    KeyRef::ADMIN,
                    KeyRef::SIGNATURE,
                    KeyRef::KEY_MANAGEMENT,
                    KeyRef::CARD_AUTH,
                ] {
                    assert!(!a(k, alg, Through2030));
                }
            }
        }
    }
    // 9C, 9D, 9E asymmetric rows equal the 9A row.
    for k in [KeyRef::SIGNATURE, KeyRef::KEY_MANAGEMENT, KeyRef::CARD_AUTH] {
        assert!(a(k, AlgorithmId::EccP384, After2030));
        assert!(a(k, AlgorithmId::Rsa2048, Through2030));
        assert!(!a(k, AlgorithmId::Rsa2048, After2030));
        assert!(!a(k, AlgorithmId::Aes128Ecb, Through2030));
    }
}

/// Table 10 has two rows for key reference 9E.
#[test]
fn card_authentication_has_a_symmetric_row() {
    let sym = KeyRow::CardAuthenticationSymmetric;
    assert!(AlgorithmId::TripleDesEcb03.allowed_for_row(sym, Era::Through2030));
    assert!(!AlgorithmId::TripleDesEcb03.allowed_for_row(sym, Era::After2030));
    assert!(AlgorithmId::Aes256Ecb.allowed_for_row(sym, Era::After2030));
    assert!(!AlgorithmId::Rsa3072.allowed_for_row(sym, Era::Through2030));
    // the primary row of 9E is the asymmetric one
    assert_eq!(
        KeyRow::of(KeyRef::CARD_AUTH),
        KeyRow::CardAuthenticationAsymmetric
    );
    assert!(!AlgorithmId::Aes128Ecb.allowed_for(KeyRef::CARD_AUTH, Era::Through2030));
}

/// Vector 15, from the standard (Part 1 §5.3, Table 6).
#[test]
fn mechanism_ids() {
    assert_eq!(MechanismId::from_byte(0x05), Some(MechanismId::Rsa3072));
    assert_eq!(MechanismId::from_byte(0x07), Some(MechanismId::Rsa2048));
    assert_eq!(MechanismId::from_byte(0x11), Some(MechanismId::EccP256));
    assert_eq!(MechanismId::from_byte(0x14), Some(MechanismId::EccP384));
    // RSA 1024, the symmetric ids and the cipher suites cannot be generated
    for b in [0x06, 0x00, 0x03, 0x08, 0x0A, 0x0C, 0x27, 0x2E, 0x01] {
        assert_eq!(MechanismId::from_byte(b), None, "{b:#04X}");
    }
    assert!(MechanismId::Rsa3072.takes_exponent());
    assert!(MechanismId::Rsa2048.takes_exponent());
    assert!(!MechanismId::EccP256.takes_exponent());
    assert!(!MechanismId::EccP384.takes_exponent());
    assert_eq!(MechanismId::EccP384.algorithm(), AlgorithmId::EccP384);
    assert_eq!(MechanismId::Rsa2048.byte(), 0x07);
}

/// The note on key `9E`, following the design document's reading. SP 800-73-5 Part 2 §3.2.4 says
/// "Exponentiation SHALL NOT be allowed on keys 9A, 9C, and 9E", where "Exponentiation" is the name of
/// tag `85`, the ECDH parameter (Table 7). The sentence does not name RSA, so SP 800-78-5 Table 10 is
/// the only source for which algorithms `9E` has, and it lists RSA 2048 (through 2030) and RSA 3072 for
/// the asymmetric Card Authentication key. Nothing in this crate encodes "no RSA decryption on 9E".
#[test]
fn card_authentication_key_is_not_barred_from_rsa_by_this_crate() {
    assert!(AlgorithmId::Rsa2048.allowed_for(KeyRef::CARD_AUTH, Era::Through2030));
    assert!(AlgorithmId::Rsa3072.allowed_for(KeyRef::CARD_AUTH, Era::Through2030));
    assert!(AlgorithmId::Rsa3072.allowed_for(KeyRef::CARD_AUTH, Era::After2030));
    assert!(AlgorithmId::Rsa3072.allowed_for(KeyRef::KEY_MANAGEMENT, Era::After2030));
}
