//! Key references (Part 1 Table 5) and authentication data references (Part 1 Table 4).

use piv_model::{Access, AuthKind, AuthRef, DataObject, KeyKind, KeyRef, RetiredSlot};

/// Vector 9, from the standard (Part 1 Tables 4 and 5): 04, 9A..9E and 82..95 are key references; 00,
/// 80, 81, 96, 97, 98 are authentication data references; the two spaces do not mix.
#[test]
fn key_references_and_auth_references_are_separate_spaces() {
    let keys: Vec<u8> = (0..=255u8).filter(|v| KeyRef::new(*v).is_some()).collect();
    let mut want: Vec<u8> = vec![0x04, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E];
    want.extend(0x82..=0x95u8);
    want.sort_unstable();
    assert_eq!(keys, want);

    let auths: Vec<u8> = (0..=255u8).filter(|v| AuthRef::new(*v).is_some()).collect();
    assert_eq!(auths, vec![0x00, 0x80, 0x81, 0x96, 0x97, 0x98]);

    // 96 is a PIN-like reference (OCC), not a key reference.
    assert_eq!(KeyRef::new(0x96), None);
    assert_eq!(AuthRef::new(0x96), Some(AuthRef::OCC_PRIMARY));
    // 9B is a key reference (administration key), not an authentication data reference.
    assert_eq!(AuthRef::new(0x9B), None);
    assert!(KeyRef::new(0x9F).is_none());
    assert!(KeyRef::new(0x81).is_none());
    assert!(KeyRef::new(0x96).is_none());
}

#[test]
fn named_constants_have_the_table_values() {
    assert_eq!(KeyRef::SECURE_MESSAGING.value(), 0x04);
    assert_eq!(KeyRef::PIV_AUTH.value(), 0x9A);
    assert_eq!(KeyRef::ADMIN.value(), 0x9B);
    assert_eq!(KeyRef::SIGNATURE.value(), 0x9C);
    assert_eq!(KeyRef::KEY_MANAGEMENT.value(), 0x9D);
    assert_eq!(KeyRef::CARD_AUTH.value(), 0x9E);
    assert_eq!(AuthRef::GLOBAL_PIN.value(), 0x00);
    assert_eq!(AuthRef::PIN.value(), 0x80);
    assert_eq!(AuthRef::PUK.value(), 0x81);
    assert_eq!(AuthRef::OCC_PRIMARY.value(), 0x96);
    assert_eq!(AuthRef::OCC_SECONDARY.value(), 0x97);
    assert_eq!(AuthRef::PAIRING_CODE.value(), 0x98);
}

/// Vector 10, from the standard (Part 1 §5.1: b7 and b6 SHALL be 0).
#[test]
fn every_defined_reference_has_b7_and_b6_clear() {
    for v in 0..=255u8 {
        if KeyRef::new(v).is_some() || AuthRef::new(v).is_some() {
            assert_eq!(v & 0x60, 0, "{v:#04X}");
        }
    }
    // 0xAA is the typo that would otherwise pass for 0x9A.
    assert!(KeyRef::new(0xAA).is_none());
}

/// Vector 11, from the standard (Part 2 §3.3.2: P2 is '04', '9A', '9C', '9D' or '9E').
#[test]
fn only_five_references_can_be_generated() {
    for v in 0..=255u8 {
        if let Some(k) = KeyRef::new(v) {
            let want = matches!(v, 0x04 | 0x9A | 0x9C | 0x9D | 0x9E);
            assert_eq!(k.generatable(), want, "{v:#04X}");
        }
    }
    assert!(!KeyRef::ADMIN.generatable());
}

#[test]
fn key_kinds() {
    assert_eq!(KeyRef::SECURE_MESSAGING.kind(), KeyKind::SecureMessaging);
    assert_eq!(KeyRef::PIV_AUTH.kind(), KeyKind::PivAuthentication);
    assert_eq!(KeyRef::ADMIN.kind(), KeyKind::Administration);
    assert_eq!(KeyRef::SIGNATURE.kind(), KeyKind::DigitalSignature);
    assert_eq!(KeyRef::KEY_MANAGEMENT.kind(), KeyKind::KeyManagement);
    assert_eq!(KeyRef::CARD_AUTH.kind(), KeyKind::CardAuthentication);
    for v in 0x82..=0x95u8 {
        assert_eq!(
            KeyRef::new(v).unwrap().kind(),
            KeyKind::RetiredKeyManagement
        );
    }
}

/// Part 1 Table 5, certificate column of the design document.
#[test]
fn certificate_objects_per_key() {
    assert_eq!(
        KeyRef::CARD_AUTH.certificate(),
        Some(DataObject::CardAuthCert)
    );
    assert_eq!(
        KeyRef::PIV_AUTH.certificate(),
        Some(DataObject::PivAuthCert)
    );
    assert_eq!(
        KeyRef::SIGNATURE.certificate(),
        Some(DataObject::SignatureCert)
    );
    assert_eq!(
        KeyRef::KEY_MANAGEMENT.certificate(),
        Some(DataObject::KeyManagementCert)
    );
    assert_eq!(KeyRef::SECURE_MESSAGING.certificate(), None);
    assert_eq!(KeyRef::ADMIN.certificate(), None);
    let slot = RetiredSlot::new(20).unwrap();
    assert_eq!(
        KeyRef::new(0x95).and_then(KeyRef::certificate),
        Some(DataObject::RetiredKeyManagementCert(slot))
    );
}

/// Part 1 Table 5, "Security Condition for Use".
#[test]
fn key_security_conditions() {
    use Access::{
        Always, Never, PinAlwaysOrOccAlways, PinOrOcc, VciAndPinAlwaysOrOccAlways, VciAndPinOrOcc,
    };
    assert_eq!(
        KeyRef::SECURE_MESSAGING.security_condition(),
        (Always, Always)
    );
    assert_eq!(
        KeyRef::PIV_AUTH.security_condition(),
        (PinOrOcc, VciAndPinOrOcc)
    );
    assert_eq!(KeyRef::ADMIN.security_condition(), (Always, Never));
    assert_eq!(
        KeyRef::SIGNATURE.security_condition(),
        (PinAlwaysOrOccAlways, VciAndPinAlwaysOrOccAlways)
    );
    assert_eq!(
        KeyRef::KEY_MANAGEMENT.security_condition(),
        (PinOrOcc, VciAndPinOrOcc)
    );
    assert_eq!(KeyRef::CARD_AUTH.security_condition(), (Always, Always));
    assert_eq!(
        KeyRef::new(0x82).unwrap().security_condition(),
        (PinOrOcc, VciAndPinOrOcc)
    );
}

/// Part 1 Table 4, key reference, type and security-condition columns (the retry columns are not
/// modelled).
#[test]
fn auth_reference_kinds_and_conditions() {
    use Access::{Always, Never, SecureMessaging, Vci};
    let rows = [
        (AuthRef::GLOBAL_PIN, AuthKind::GlobalPin, (Always, Vci)),
        (AuthRef::PIN, AuthKind::PivPin, (Always, Vci)),
        (AuthRef::PUK, AuthKind::Puk, (Always, Never)),
        (
            AuthRef::OCC_PRIMARY,
            AuthKind::PrimaryFingerOcc,
            (Always, SecureMessaging),
        ),
        (
            AuthRef::OCC_SECONDARY,
            AuthKind::SecondaryFingerOcc,
            (Always, SecureMessaging),
        ),
        (
            AuthRef::PAIRING_CODE,
            AuthKind::PairingCode,
            (Always, SecureMessaging),
        ),
    ];
    for (a, kind, cond) in rows {
        assert_eq!(a.kind(), kind);
        assert_eq!(a.security_condition(), cond);
    }
}

/// From the standard: Part 1 Table 4, "Retry Counter Value" and "Number of Unblocks". Read from the raw
/// extraction, where the rows for `96`, `97` and `98` are contiguous.
#[test]
fn auth_reference_retry_and_unblock_cells() {
    use piv_model::{RetryLimit::IssuerSpecific as RI, RetryLimit::TenOrLower, Unblocks};
    let rows = [
        (0x00, TenOrLower, Unblocks::PlatformSpecific),
        (0x80, TenOrLower, Unblocks::IssuerSpecific),
        (0x81, RI, Unblocks::IssuerSpecific),
        (0x96, TenOrLower, Unblocks::IssuerSpecific),
        (0x97, TenOrLower, Unblocks::IssuerSpecific),
        (0x98, RI, Unblocks::IssuerSpecific),
    ];
    for (v, retry, unblocks) in rows {
        let a = AuthRef::new(v).unwrap();
        assert_eq!(a.retry_limit(), retry, "{v:#04X}");
        assert_eq!(a.unblocks(), unblocks, "{v:#04X}");
    }
}

/// Part 2 §3.2.1 footnote 7 against Part 1 Table 4: both statements are kept. Table 4 prints "Issuer
/// Specific" for the pairing code; the footnote says it has no retry counter; §3.2.1.3 answers a wrong
/// pairing code with `63 00`.
#[test]
fn pairing_code_has_no_retry_counter_while_table_4_prints_issuer_specific() {
    use piv_model::RetryLimit;
    for v in [0x00, 0x80, 0x81, 0x96, 0x97] {
        assert!(AuthRef::new(v).unwrap().has_retry_counter(), "{v:#04X}");
    }
    assert!(!AuthRef::PAIRING_CODE.has_retry_counter());
    assert_eq!(
        AuthRef::PAIRING_CODE.retry_limit(),
        RetryLimit::IssuerSpecific
    );
}
