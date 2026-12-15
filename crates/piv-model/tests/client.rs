//! The client API of SP 800-73-5 Part 3: entry points, return codes and the two templates.

use ReturnCode as R;
use piv_model::{
    AUTHENTICATOR_KEY_REFERENCE_TAG, AUTHENTICATOR_REFERENCE_DATA_TAG, AUTHENTICATOR_TEMPLATE_TAG,
    CONNECTION_DESCRIPTION_MIN_BUFFER, CONNECTION_DESCRIPTION_TAG, ClientFunction, ClientGroup,
    ConnectionElement, GET_DATA_EMPTY_OBJECT, KeyRef, LOG_IN_WITHOUT_SM, ReturnCode,
    VERSION_STRINGS_800_73_5, crypt_return_for_key,
};

/// Table 1 of Part 3: eleven names in this order, and the group of each.
#[test]
fn table_1_entry_points_and_groups() {
    let names: Vec<&str> = ClientFunction::ALL.iter().map(|f| f.name()).collect();
    assert_eq!(
        names,
        [
            "pivMiddlewareVersion",
            "pivConnect",
            "pivDisconnect",
            "pivSelectCardApplication",
            "pivEstablishSecureMessaging",
            "pivLogIntoCardApplication",
            "pivGetData",
            "pivLogoutOfCardApplication",
            "pivCrypt",
            "pivPutData",
            "pivGenerateKeyPair",
        ]
    );
    let in_group = |g| {
        ClientFunction::ALL
            .iter()
            .filter(|f| f.group() == g)
            .count()
    };
    assert_eq!(in_group(ClientGroup::Communication), 3);
    assert_eq!(in_group(ClientGroup::DataAccess), 5);
    assert_eq!(in_group(ClientGroup::CryptographicOperations), 1);
    assert_eq!(in_group(ClientGroup::Administration), 2);
    assert_eq!(
        ClientFunction::Crypt.group(),
        ClientGroup::CryptographicOperations
    );
    assert_eq!(ClientFunction::PutData.group(), ClientGroup::Administration);
}

/// The return codes of §3.1.1 to §3.4.2, one list per entry point, in the printed order.
#[test]
fn return_code_lists_of_every_entry_point() {
    use ClientFunction as F;
    assert_eq!(F::MiddlewareVersion.return_codes(), [R::Ok]);
    assert_eq!(
        F::Connect.return_codes(),
        [
            R::Ok,
            R::ConnectionDescriptionMalformed,
            R::ConnectionFailure,
            R::ConnectionLocked
        ]
    );
    assert_eq!(
        F::Disconnect.return_codes(),
        [R::Ok, R::InvalidCardHandle, R::CardReaderError]
    );
    assert_eq!(
        F::SelectCardApplication.return_codes(),
        [
            R::Ok,
            R::InvalidCardHandle,
            R::CardApplicationNotFound,
            R::CardReaderError,
            R::InsufficientBuffer
        ]
    );
    assert_eq!(
        F::EstablishSecureMessaging.return_codes(),
        [R::Ok, R::InvalidCardHandle, R::CardReaderError, R::SmFailed]
    );
    assert_eq!(
        F::LogIntoCardApplication.return_codes(),
        [
            R::Ok,
            R::InvalidCardHandle,
            R::AuthenticatorMalformed,
            R::AuthenticationFailure,
            R::SecurityConditionsNotSatisfied,
            R::CardReaderError,
            R::SmFailed
        ]
    );
    assert_eq!(
        F::GetData.return_codes(),
        [
            R::Ok,
            R::InvalidCardHandle,
            R::InvalidOid,
            R::DataObjectNotFound,
            R::SecurityConditionsNotSatisfied,
            R::CardReaderError,
            R::SmFailed,
            R::InsufficientBuffer
        ]
    );
    assert_eq!(
        F::LogoutOfCardApplication.return_codes(),
        [R::Ok, R::InvalidCardHandle, R::CardReaderError]
    );
    assert_eq!(
        F::Crypt.return_codes(),
        [
            R::Ok,
            R::InvalidCardHandle,
            R::InvalidKeyrefOrAlgorithm,
            R::SecurityConditionsNotSatisfied,
            R::InputBytesMalformed,
            R::CardReaderError,
            R::SmFailed,
            R::InsufficientBuffer
        ]
    );
    assert_eq!(
        F::PutData.return_codes(),
        [
            R::Ok,
            R::InvalidCardHandle,
            R::InvalidOid,
            R::CardReaderError,
            R::InsufficientCardResource,
            R::SecurityConditionsNotSatisfied,
            R::FunctionNotSupported
        ]
    );
    assert_eq!(
        F::GenerateKeyPair.return_codes(),
        [
            R::Ok,
            R::InvalidCardHandle,
            R::SecurityConditionsNotSatisfied,
            R::FunctionNotSupported,
            R::InvalidKeyOrKeyAlgCombination,
            R::UnsupportedCryptographicMechanism,
            R::CardReaderError,
            R::InsufficientBuffer
        ]
    );
}

/// Which entry points have an output buffer (the ones that say they set the length and return
/// `PIV_INSUFFICIENT_BUFFER`): select, get data, crypt, generate. Put data, which has none, does not.
#[test]
fn insufficient_buffer_belongs_to_the_four_entry_points_with_an_output_buffer() {
    let with: Vec<&str> = ClientFunction::ALL
        .iter()
        .filter(|f| f.has_output_buffer())
        .map(|f| f.name())
        .collect();
    assert_eq!(
        with,
        [
            "pivSelectCardApplication",
            "pivGetData",
            "pivCrypt",
            "pivGenerateKeyPair"
        ]
    );
}

/// Every return code is used by some entry point, and `PIV_OK` heads each list.
#[test]
fn every_code_is_listed_somewhere_and_ok_is_first() {
    let all = [
        R::Ok,
        R::InvalidCardHandle,
        R::ConnectionDescriptionMalformed,
        R::ConnectionFailure,
        R::ConnectionLocked,
        R::CardReaderError,
        R::CardApplicationNotFound,
        R::InsufficientBuffer,
        R::SmFailed,
        R::AuthenticatorMalformed,
        R::AuthenticationFailure,
        R::SecurityConditionsNotSatisfied,
        R::InvalidOid,
        R::DataObjectNotFound,
        R::InvalidKeyrefOrAlgorithm,
        R::InputBytesMalformed,
        R::InsufficientCardResource,
        R::FunctionNotSupported,
        R::InvalidKeyOrKeyAlgCombination,
        R::UnsupportedCryptographicMechanism,
    ];
    for code in all {
        assert!(
            ClientFunction::ALL
                .iter()
                .any(|f| f.return_codes().contains(&code)),
            "{code:?} is on no list"
        );
    }
    for f in ClientFunction::ALL {
        assert_eq!(f.return_codes()[0], R::Ok, "{}", f.name());
    }
}

/// Sections 3.1.1, 3.2.3, 3.2.3.1, 3.3.1 and 3.4: the stated SHALLs.
#[test]
fn stated_rules_of_the_client_api() {
    // §3.3.1: key reference 04 is refused by pivCrypt; the others are not decided by this rule.
    assert_eq!(
        crypt_return_for_key(KeyRef::SECURE_MESSAGING),
        Some(R::InvalidKeyrefOrAlgorithm)
    );
    assert_eq!(crypt_return_for_key(KeyRef::PIV_AUTH), None);
    assert_eq!(crypt_return_for_key(KeyRef::CARD_AUTH), None);
    // §3.2.3.1: a zero-length data object is "not found".
    assert_eq!(GET_DATA_EMPTY_OBJECT, R::DataObjectNotFound);
    // §3.2.3: no authenticators over contactless without SM.
    assert_eq!(LOG_IN_WITHOUT_SM, R::SecurityConditionsNotSatisfied);
    // §3.4: only the two card-management functions are contact-only.
    let contact_only: Vec<_> = ClientFunction::ALL
        .iter()
        .filter(|f| f.contact_only())
        .collect();
    assert_eq!(
        contact_only,
        [&ClientFunction::PutData, &ClientFunction::GenerateKeyPair]
    );
    // §3.1.1: without SM, everything but pivEstablishSecureMessaging.
    let optional: Vec<_> = ClientFunction::ALL
        .iter()
        .filter(|f| f.optional_without_sm())
        .collect();
    assert_eq!(optional, [&ClientFunction::EstablishSecureMessaging]);
    assert_eq!(
        VERSION_STRINGS_800_73_5,
        ["800-73-5 Client API", "800-73-5 Client API with SM"]
    );
    assert_eq!(CONNECTION_DESCRIPTION_MIN_BUFFER, 2048);
}

/// Table 2: tags `81` to `86` are the `8x` series, `90` to `93` the `9x` series.
#[test]
fn table_2_connection_description_tags() {
    use ConnectionElement as C;
    let tags: Vec<u8> = C::ALL.iter().map(|c| c.tag()).collect();
    assert_eq!(
        tags,
        [0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x90, 0x91, 0x92, 0x93]
    );
    for c in C::ALL {
        assert_eq!(C::from_tag(c.tag()), Some(c));
    }
    for t in [0x00, 0x80, 0x87, 0x8F, 0x94, 0xFF] {
        assert_eq!(C::from_tag(t), None, "{t:02X}");
    }
    assert_eq!(C::PcSc.tag(), 0x81);
    assert_eq!(C::Scp.tag(), 0x82);
    assert_eq!(C::Local.tag(), 0x90);
    assert_eq!(C::Isdn.tag(), 0x93);
    assert!(C::CryptoApi.is_interface_device());
    assert!(!C::Local.is_interface_device());
    assert_eq!(CONNECTION_DESCRIPTION_TAG, [0x7F, 0x21]);
}

/// The three worked examples of §3.1.2, from the standard: the tags in them are the Table 2 tags and
/// the template length byte is the sum of its elements.
#[test]
fn worked_connection_descriptions_of_section_3_1_2() {
    use ConnectionElement as C;
    let ex1 = [
        0x7F, 0x21, 0x0C, 0x82, 0x04, 0x41, 0x63, 0x6D, 0x65, 0x91, 0x04, 0xC0, 0x00, 0x02, 0x17,
    ];
    let ex2 = [
        0x7F, 0x21, 0x0B, 0x82, 0x01, 0x00, 0x93, 0x06, 0x16, 0x17, 0x55, 0x50, 0x12, 0x3F,
    ];
    let ex3 = [0x7F, 0x21, 0x04, 0x81, 0x00, 0x90, 0x00];
    for ex in [&ex1[..], &ex2[..], &ex3[..]] {
        assert_eq!(ex[..2], CONNECTION_DESCRIPTION_TAG);
        assert_eq!(usize::from(ex[2]), ex.len() - 3);
    }
    assert_eq!(C::from_tag(ex1[3]), Some(C::Scp));
    assert_eq!(C::from_tag(ex1[9]), Some(C::Ip));
    assert_eq!(C::from_tag(ex2[3]), Some(C::Scp));
    assert_eq!(C::from_tag(ex2[6]), Some(C::Isdn));
    assert_eq!(C::from_tag(ex3[3]), Some(C::PcSc));
    assert_eq!(C::from_tag(ex3[5]), Some(C::Local));
    // One selection from each series.
    for ex in [&ex1[..], &ex2[..], &ex3[..]] {
        assert!(C::from_tag(ex[3]).unwrap().is_interface_device());
    }
}

/// Table 3: the authenticator template is `67` holding `81` and `83`.
#[test]
fn table_3_authenticator_template_tags() {
    assert_eq!(AUTHENTICATOR_TEMPLATE_TAG, 0x67);
    assert_eq!(AUTHENTICATOR_REFERENCE_DATA_TAG, 0x81);
    assert_eq!(AUTHENTICATOR_KEY_REFERENCE_TAG, 0x83);
}
