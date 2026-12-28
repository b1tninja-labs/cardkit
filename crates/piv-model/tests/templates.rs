//! The three templates a host exchanges with the card. A vector marked "standard" is bytes of a worked
//! example of SP 800-73-5 Part 2 Appendix A, with its filler replaced; every other one is constructed from
//! the field tables. None comes from a device. The vectors marked "applet" are constructed to have the
//! layout `piv-applet` writes; this crate does not depend on it.

use TemplateError::{
    BadLength, BadTag, BadValue, Duplicate, Missing, TrailingData, Truncated, UnknownTag,
    WrongTemplate,
};
use piv_model::secure_messaging::CipherSuite;
use piv_model::{
    Algorithms, ApplicationProperties, BuildError, ControlReference, DynamicAuthentication,
    MechanismId, PIV_AID, PIV_RID, PublicKey, TemplateError, rsa_exponent_in_range,
};

fn built(write: impl Fn(&mut [u8]) -> Result<usize, BuildError>) -> Vec<u8> {
    let mut out = vec![0xAA; 70_000];
    let len = write(&mut out).unwrap();
    assert!(out[len..].iter().all(|&b| b == 0xAA));
    out.truncate(len);
    out
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// Constructed; the layout `piv-applet` answers SELECT with.
fn applet_apt() -> Vec<u8> {
    cat(&[
        &[0x61, 0x16, 0x4F, 0x0B],
        &PIV_AID,
        &[0x79, 0x07, 0x4F, 0x05],
        &PIV_RID,
    ])
}

#[test]
fn constructed_apt_of_the_applet_is_read_and_written_back() {
    let bytes = applet_apt();
    let apt = ApplicationProperties::parse(&bytes).unwrap();
    assert_eq!(apt.aid, PIV_AID);
    assert_eq!(apt.authority_aid, PIV_RID);
    assert_eq!((apt.label, apt.url, apt.algorithms), (None, None, None));
    assert_eq!(built(|o| apt.write(o)), bytes);
}

#[test]
fn constructed_apt_with_every_object_of_tables_3_and_5() {
    let apt = ApplicationProperties {
        aid: &PIV_AID,
        authority_aid: &PIV_RID,
        label: Some(b"PIV"),
        url: Some(b"u"),
        algorithms: Algorithms::from_ids(&[0x27, 0x11]),
    };
    let bytes = cat(&[
        &[0x61, 0x2A, 0x4F, 0x0B],
        &PIV_AID,
        &[0x79, 0x07, 0x4F, 0x05],
        &PIV_RID,
        &[0x50, 0x03, b'P', b'I', b'V', 0x5F, 0x50, 0x01, b'u'],
        &[
            0xAC, 0x09, 0x80, 0x01, 0x27, 0x80, 0x01, 0x11, 0x06, 0x01, 0x00,
        ],
    ]);
    assert_eq!(built(|o| apt.write(o)), bytes);
    let read = ApplicationProperties::parse(&bytes).unwrap();
    assert_eq!(read, apt);
    assert!(read.algorithms.unwrap().ids().eq([0x27, 0x11]));
    assert_ne!(read.algorithms, Algorithms::from_ids(&[0x27]));
    assert_ne!(read.algorithms, Algorithms::from_ids(&[0x11, 0x27]));
    assert!(Algorithms::from_ids(&[]).is_none());
}

#[test]
fn constructed_apt_skips_unlisted_objects_and_refuses_bad_ones() {
    let parse = |inner: &[u8]| {
        let bytes = cat(&[&[0x61, u8::try_from(inner.len()).unwrap()], inner]);
        ApplicationProperties::parse(&bytes).map(|a| (a.aid.to_vec(), a.authority_aid.to_vec()))
    };
    let aid: &[u8] = &[0x4F, 0x01, 0x07];
    let authority: &[u8] = &[0x79, 0x03, 0x4F, 0x01, 0x09];
    let good = Ok((vec![0x07], vec![0x09]));
    assert_eq!(parse(&cat(&[aid, authority])), good);
    assert_eq!(parse(&cat(&[authority, &[0x99, 0x01, 0x00], aid])), good);
    assert_eq!(
        parse(&cat(&[
            aid,
            &[0x79, 0x06, 0x98, 0x01, 0x00, 0x4F, 0x01, 0x09]
        ])),
        good
    );
    let unlisted_in_ac: &[u8] = &[
        0xAC, 0x09, 0x97, 0x01, 0x05, 0x80, 0x01, 0x11, 0x06, 0x01, 0x00,
    ];
    assert_eq!(parse(&cat(&[aid, authority, unlisted_in_ac])), good);

    assert_eq!(parse(authority), Err(Missing(0x4F)));
    assert_eq!(parse(aid), Err(Missing(0x79)));
    assert_eq!(parse(&cat(&[aid, &[0x79, 0x00]])), Err(Missing(0x4F)));
    assert_eq!(
        parse(&cat(&[&[0x4F, 0x00], authority])),
        Err(BadValue(0x4F))
    );
    assert_eq!(
        parse(&cat(&[aid, &[0x79, 0x02, 0x4F, 0x00]])),
        Err(BadValue(0x4F))
    );
    assert_eq!(parse(&cat(&[aid, aid, authority])), Err(Duplicate(0x4F)));
    assert_eq!(
        parse(&cat(&[aid, authority, authority])),
        Err(Duplicate(0x79))
    );
    let twice = cat(&[aid, &[0x79, 0x06, 0x4F, 0x01, 0x09, 0x4F, 0x01, 0x09]]);
    assert_eq!(parse(&twice), Err(Duplicate(0x4F)));
    for (object, tag) in [(&[0x50, 0x00][..], 0x50), (&[0x5F, 0x50, 0x00], 0x5F50)] {
        let twice = cat(&[aid, authority, object, object]);
        assert_eq!(parse(&twice), Err(Duplicate(tag)));
    }
    let ac = |inner: &[u8]| {
        let len = u8::try_from(inner.len()).unwrap();
        parse(&cat(&[aid, authority, &[0xAC, len], inner]))
    };
    assert_eq!(ac(&[0x06, 0x01, 0x00]), Err(Missing(0x80)));
    assert_eq!(ac(&[0x80, 0x01, 0x11]), Err(Missing(0x06)));
    assert_eq!(
        ac(&[0x80, 0x02, 0x11, 0x11, 0x06, 0x01, 0x00]),
        Err(BadValue(0x80))
    );
    assert_eq!(
        ac(&[0x80, 0x01, 0x11, 0x06, 0x01, 0x01]),
        Err(BadValue(0x06))
    );
    assert_eq!(
        ac(&[0x80, 0x01, 0x11, 0x06, 0x01, 0x00, 0x06, 0x01, 0x00]),
        Err(Duplicate(0x06))
    );
}

/// Appendix A.1 (Table 22) and A.2 (Table 23): the administrator's challenge and witness.
#[test]
fn standard_administration_key_exchanges() {
    const EMPTY: Option<&[u8]> = Some(&[]);
    let data: [u8; 16] = core::array::from_fn(|i| u8::try_from(i).unwrap() + 1);
    let none = DynamicAuthentication::default();
    let cases = [
        (
            DynamicAuthentication {
                challenge: EMPTY,
                ..none
            },
            vec![0x7C, 0x02, 0x81, 0x00],
        ),
        (
            DynamicAuthentication {
                challenge: Some(&data),
                ..none
            },
            cat(&[&[0x7C, 0x12, 0x81, 0x10], &data]),
        ),
        (
            DynamicAuthentication {
                response: Some(&data),
                ..none
            },
            cat(&[&[0x7C, 0x12, 0x82, 0x10], &data]),
        ),
        (
            DynamicAuthentication {
                witness: EMPTY,
                ..none
            },
            vec![0x7C, 0x02, 0x80, 0x00],
        ),
        (
            DynamicAuthentication {
                witness: Some(&data),
                ..none
            },
            cat(&[&[0x7C, 0x12, 0x80, 0x10], &data]),
        ),
    ];
    for (template, bytes) in cases {
        assert_eq!(built(|o| template.write(o)), bytes);
        assert_eq!(DynamicAuthentication::parse(&bytes), Ok(template));
    }
}

/// Table 23's second command prints `7C 24`, two bytes short of the objects it lists (`80 10`, `81 10`,
/// `82 00`, 38 bytes). The length this crate writes is the sum; the printed one is refused.
#[test]
fn standard_mutual_authentication_second_command_and_its_printed_length() {
    let template = DynamicAuthentication {
        witness: Some(&[0x01; 16]),
        challenge: Some(&[0x09; 16]),
        response: Some(&[]),
        exponentiation: None,
    };
    let mut bytes = cat(&[
        &[0x7C, 0x26, 0x80, 0x10],
        &[0x01; 16],
        &[0x81, 0x10],
        &[0x09; 16],
        &[0x82, 0x00],
    ]);
    assert_eq!(built(|o| template.write(o)), bytes);
    assert_eq!(DynamicAuthentication::parse(&bytes), Ok(template));
    bytes[1] = 0x24;
    assert_eq!(
        DynamicAuthentication::parse(&bytes),
        Err(TemplateError::TrailingData)
    );
}

/// Appendix A.3 (Table 24), RSA 2048, and A.5.2.1.1, ECDH P-256.
#[test]
fn standard_signature_and_ecdh_templates() {
    let block = [0x5A; 256];
    let command = DynamicAuthentication {
        challenge: Some(&block),
        response: Some(&[]),
        ..DynamicAuthentication::default()
    };
    let bytes = cat(&[
        &[0x7C, 0x82, 0x01, 0x06, 0x82, 0x00, 0x81, 0x82, 0x01, 0x00],
        &block,
    ]);
    assert_eq!(built(|o| command.write(o)), bytes);
    assert_eq!(DynamicAuthentication::parse(&bytes), Ok(command));

    let response = DynamicAuthentication {
        response: Some(&block),
        ..DynamicAuthentication::default()
    };
    let bytes = cat(&[&[0x7C, 0x82, 0x01, 0x04, 0x82, 0x82, 0x01, 0x00], &block]);
    assert_eq!(built(|o| response.write(o)), bytes);
    assert_eq!(DynamicAuthentication::parse(&bytes), Ok(response));

    let point = [0x04; 65];
    let ecdh = DynamicAuthentication {
        response: Some(&[]),
        exponentiation: Some(&point),
        ..DynamicAuthentication::default()
    };
    let bytes = cat(&[&[0x7C, 0x45, 0x82, 0x00, 0x85, 0x41], &point]);
    assert_eq!(built(|o| ecdh.write(o)), bytes);
    assert_eq!(DynamicAuthentication::parse(&bytes), Ok(ecdh));
}

#[test]
fn constructed_authentication_templates_that_are_refused_or_tolerated() {
    let parse = DynamicAuthentication::parse;
    assert_eq!(parse(&[0x7C, 0x00]), Ok(DynamicAuthentication::default()));
    // a longer length form than needed, and objects in another order
    let read = parse(&[0x7C, 0x81, 0x05, 0x81, 0x01, 0xAB, 0x82, 0x00]).unwrap();
    assert_eq!(read.challenge, Some(&[0xAB][..]));
    assert_eq!(read.response, Some(&[][..]));
    assert_eq!(parse(&[]), Err(Truncated));
    assert_eq!(parse(&[0x7C]), Err(Truncated));
    assert_eq!(parse(&[0x7C, 0x02, 0x82]), Err(Truncated));
    assert_eq!(parse(&[0x7C, 0x02, 0x82, 0x01]), Err(Truncated));
    assert_eq!(parse(&[0x7C, 0x80]), Err(BadLength));
    assert_eq!(parse(&[0x7C, 0x85, 0, 0, 0, 0, 0]), Err(BadLength));
    assert_eq!(parse(&[0x7C, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]), Err(Truncated));
    assert_eq!(parse(&[0x7D, 0x00]), Err(WrongTemplate(0x7D)));
    assert_eq!(parse(&[0x7C, 0x00, 0x01]), Err(TrailingData));
    assert_eq!(parse(&[0x7C, 0x02, 0xFF, 0x00]), Err(BadTag));
    assert_eq!(
        parse(&[0x7C, 0x05, 0x5F, 0x81, 0x81, 0x01, 0x00]),
        Err(BadTag)
    );
    assert_eq!(parse(&[0x7C, 0x02, 0x83, 0x00]), Err(UnknownTag(0x83)));
    for tag in [0x80, 0x81, 0x82, 0x85] {
        let bytes = [0x7C, 0x04, tag, 0x00, tag, 0x00];
        assert_eq!(
            DynamicAuthentication::parse(&bytes),
            Err(Duplicate(u32::from(tag)))
        );
    }
}

/// Constructed; the layout `piv-applet` answers GENERATE with.
#[test]
fn constructed_public_keys_of_every_mechanism() {
    let exponent: &[u8] = &[0x01, 0x00, 0x01];
    for (mechanism, modulus_len, header) in [
        (
            MechanismId::Rsa2048,
            256,
            [0x7F, 0x49, 0x82, 0x01, 0x09, 0x81, 0x82, 0x01, 0x00],
        ),
        (
            MechanismId::Rsa3072,
            384,
            [0x7F, 0x49, 0x82, 0x01, 0x89, 0x81, 0x82, 0x01, 0x80],
        ),
    ] {
        let modulus = vec![0xC3; modulus_len];
        let bytes = cat(&[&header, &modulus, &[0x82, 0x03], exponent]);
        let key = PublicKey::Rsa {
            modulus: &modulus,
            exponent,
        };
        assert_eq!(built(|o| key.write(o)), bytes);
        assert_eq!(PublicKey::parse(mechanism, &bytes), Ok(key));
    }
    for (mechanism, header) in [
        (MechanismId::EccP256, [0x7F, 0x49, 0x43, 0x86, 0x41]),
        (MechanismId::EccP384, [0x7F, 0x49, 0x63, 0x86, 0x61]),
    ] {
        let mut point = vec![0x22; usize::from(header[4])];
        point[0] = 0x04;
        let bytes = cat(&[&header, &point]);
        let key = PublicKey::Ecc { point: &point };
        assert_eq!(built(|o| key.write(o)), bytes);
        assert_eq!(PublicKey::parse(mechanism, &bytes), Ok(key));
    }
}

#[test]
fn constructed_public_keys_that_do_not_fit_the_mechanism() {
    let rsa =
        |modulus: &[u8], exponent: &[u8]| built(|o| PublicKey::Rsa { modulus, exponent }.write(o));
    let ecc = |point: &[u8]| built(|o| PublicKey::Ecc { point }.write(o));
    let parse = |m, b: &[u8]| PublicKey::parse(m, b).map(|_| ());
    let e: &[u8] = &[0x03];
    for len in [255, 257, 384] {
        assert_eq!(
            parse(MechanismId::Rsa2048, &rsa(&vec![1; len], e)),
            Err(BadValue(0x81))
        );
    }
    // Spelt by hand: the builder writes no empty value.
    let no_exponent = cat(&[
        &[0x7F, 0x49, 0x82, 0x01, 0x06, 0x81, 0x82, 0x01, 0x00],
        &[1; 256],
        &[0x82, 0x00],
    ]);
    assert_eq!(
        parse(MechanismId::Rsa2048, &no_exponent),
        Err(BadValue(0x82))
    );
    let mut point = [0x04; 65];
    assert_eq!(
        parse(MechanismId::EccP384, &ecc(&point)),
        Err(BadValue(0x86))
    );
    assert_eq!(
        parse(MechanismId::EccP256, &ecc(&point[..64])),
        Err(BadValue(0x86))
    );
    assert_eq!(
        parse(MechanismId::Rsa2048, &ecc(&point)),
        Err(UnknownTag(0x86))
    );
    assert_eq!(
        parse(MechanismId::EccP256, &rsa(&[1; 256], e)),
        Err(UnknownTag(0x81))
    );
    point[0] = 0x02;
    assert_eq!(
        parse(MechanismId::EccP256, &ecc(&point)),
        Err(BadValue(0x86))
    );
    assert_eq!(
        parse(MechanismId::Rsa2048, &[0x7F, 0x49, 0x00]),
        Err(Missing(0x81))
    );
    assert_eq!(
        parse(MechanismId::Rsa2048, &[0x7F, 0x49, 0x02, 0x81, 0x00]),
        Err(Missing(0x82))
    );
    assert_eq!(
        parse(MechanismId::EccP256, &[0x7F, 0x49, 0x00]),
        Err(Missing(0x86))
    );
    for (mechanism, tag) in [
        (MechanismId::Rsa2048, 0x81),
        (MechanismId::Rsa2048, 0x82),
        (MechanismId::EccP256, 0x86),
    ] {
        let bytes = [0x7F, 0x49, 0x04, tag, 0x00, tag, 0x00];
        assert_eq!(parse(mechanism, &bytes), Err(Duplicate(u32::from(tag))));
    }
}

type Write<'a> = &'a dyn Fn(&mut [u8]) -> Result<usize, BuildError>;
type Parse<'a> = &'a dyn Fn(&[u8]) -> Result<(), TemplateError>;

#[test]
fn builders_write_nothing_when_they_refuse() {
    let apt_bytes = applet_apt();
    let apt = ApplicationProperties::parse(&apt_bytes).unwrap();
    let auth = DynamicAuthentication {
        challenge: Some(&[1; 200]),
        ..DynamicAuthentication::default()
    };
    let key = PublicKey::Ecc { point: &[4; 65] };
    let request = ControlReference {
        mechanism: MechanismId::Rsa2048,
        parameter: Some(&[1, 0, 1]),
    };
    let writers: [Write; 4] = [
        &|o| apt.write(o),
        &|o| auth.write(o),
        &|o| key.write(o),
        &|o| request.write(o),
    ];
    for write in writers {
        let needed = built(write).len();
        let mut out = vec![0xAA; needed - 1];
        assert_eq!(write(&mut out), Err(BuildError::BufferTooSmall { needed }));
        assert!(out.iter().all(|&b| b == 0xAA));
        assert_eq!(write(&mut vec![0; needed]), Ok(needed));
    }
}

#[test]
fn builders_refuse_values_and_templates_over_65535_bytes() {
    let long = vec![0; 0x1_0000];
    let mut out = vec![0; 200_000];
    let over = |value| DynamicAuthentication {
        response: Some(value),
        ..DynamicAuthentication::default()
    };
    assert_eq!(over(&long).write(&mut out), Err(BuildError::TooLong));
    // the value fits, the template around it does not
    assert_eq!(
        over(&long[..0xFFFF]).write(&mut out),
        Err(BuildError::TooLong)
    );
    assert_eq!(over(&long[..0xFFFB]).write(&mut out), Ok(0x1_0003));
    let apt = ApplicationProperties {
        aid: &PIV_AID,
        authority_aid: &PIV_RID,
        label: None,
        url: None,
        algorithms: Algorithms::from_ids(&long),
    };
    assert_eq!(apt.write(&mut out), Err(BuildError::TooLong));
    let key = PublicKey::Ecc { point: &long };
    assert_eq!(key.write(&mut out), Err(BuildError::TooLong));
}

#[test]
fn constructed_length_forms_change_at_128_and_256_bytes() {
    for (len, header) in [
        (125, &[0x7C, 0x7F, 0x82, 0x7D][..]),
        (126, &[0x7C, 0x81, 0x80, 0x82, 0x7E]),
        (127, &[0x7C, 0x81, 0x81, 0x82, 0x7F]),
        (128, &[0x7C, 0x81, 0x83, 0x82, 0x81, 0x80]),
        (255, &[0x7C, 0x82, 0x01, 0x02, 0x82, 0x81, 0xFF]),
        (256, &[0x7C, 0x82, 0x01, 0x04, 0x82, 0x82, 0x01, 0x00]),
    ] {
        let value = vec![0x33; len];
        let template = DynamicAuthentication {
            response: Some(&value),
            ..DynamicAuthentication::default()
        };
        assert_eq!(
            built(|o| template.write(o)),
            cat(&[header, &value]),
            "{len}"
        );
    }
}

/// Appendix A.6 (Table 25) and §4.1.8: the key establishment command, `81` before `82 00`. CBH and `IDsH`
/// are zeros there and X and Y are not printed.
#[test]
fn standard_key_establishment_command_puts_the_challenge_first() {
    let mut data = [0; 74];
    data[9] = 0x04;
    let command = DynamicAuthentication {
        challenge: Some(&data),
        response: Some(&[]),
        ..DynamicAuthentication::default()
    };
    let bytes = cat(&[&[0x7C, 0x4E, 0x81, 0x4A], &data, &[0x82, 0x00]]);
    assert_eq!(built(|o| command.write_key_establishment(o)), bytes);
    assert_eq!(DynamicAuthentication::parse(&bytes), Ok(command));
    // the same objects for another use keep `82 00` first
    assert_eq!(built(|o| command.write(o))[..4], [0x7C, 0x4E, 0x82, 0x00]);
}

#[test]
fn constructed_orders_with_a_challenge_and_an_exponentiation() {
    let template = DynamicAuthentication {
        challenge: Some(&[0xC1]),
        response: Some(&[]),
        exponentiation: Some(&[0xE5]),
        ..DynamicAuthentication::default()
    };
    assert_eq!(
        built(|o| template.write(o)),
        [0x7C, 0x08, 0x82, 0x00, 0x81, 0x01, 0xC1, 0x85, 0x01, 0xE5]
    );
    assert_eq!(
        built(|o| template.write_key_establishment(o)),
        [0x7C, 0x08, 0x81, 0x01, 0xC1, 0x82, 0x00, 0x85, 0x01, 0xE5]
    );
}

#[test]
fn constructed_padding_surrounds_a_template_but_does_not_enter_it() {
    let apt = applet_apt();
    let key = built(|o| PublicKey::Ecc { point: &[4; 65] }.write(o));
    let auth: &[u8] = &[0x7C, 0x02, 0x82, 0x00];
    let parsers: [(&[u8], Parse); 3] = [
        (&apt, &|b| ApplicationProperties::parse(b).map(|_| ())),
        (auth, &|b| DynamicAuthentication::parse(b).map(|_| ())),
        (&key, &|b| {
            PublicKey::parse(MechanismId::EccP256, b).map(|_| ())
        }),
    ];
    for (bytes, parse) in parsers {
        assert_eq!(parse(&cat(&[&[0x00, 0xFF], bytes, &[0xFF, 0x00]])), Ok(()));
        for after in [&[0x01][..], &[0x00, 0x7C, 0x00]] {
            assert_eq!(parse(&cat(&[bytes, after])), Err(TrailingData));
        }
        assert_eq!(parse(&[0x00, 0xFF]), Err(Truncated));
    }
    for inner in [0x00, 0xFF] {
        let auth = [0x7C, 0x03, inner, 0x82, 0x00];
        assert_eq!(DynamicAuthentication::parse(&auth), Err(BadTag));
        let auth = [0x7C, 0x03, 0x82, 0x00, inner];
        assert_eq!(DynamicAuthentication::parse(&auth), Err(BadTag));
    }
}

/// Lengths written longer than needed, `83` and `84` among them.
#[test]
fn constructed_three_and_four_byte_length_fields_are_read() {
    for bytes in [
        &[0x7C, 0x83, 0x00, 0x00, 0x03, 0x82, 0x01, 0xAB][..],
        &[0x7C, 0x84, 0x00, 0x00, 0x00, 0x03, 0x82, 0x01, 0xAB],
        &[0x7C, 0x06, 0x82, 0x83, 0x00, 0x00, 0x01, 0xAB],
        &[0x7C, 0x07, 0x82, 0x84, 0x00, 0x00, 0x00, 0x01, 0xAB],
    ] {
        let read = DynamicAuthentication::parse(bytes).unwrap();
        assert_eq!(read.response, Some(&[0xAB][..]), "{bytes:02X?}");
    }
    // every length byte counts
    let mut long = vec![
        0x7C, 0x84, 0x00, 0x01, 0x00, 0x08, 0x82, 0x83, 0x01, 0x00, 0x03,
    ];
    long.resize(long.len() + 0x1_0003, 0x5A);
    let read = DynamicAuthentication::parse(&long).unwrap();
    assert_eq!(read.response.unwrap().len(), 0x1_0003);
}

#[test]
fn constructed_apt_skips_unlisted_tags_of_two_and_three_bytes() {
    let inner = cat(&[
        &[0x9F, 0x81, 0x01, 0x01, 0x00],
        &[0x4F, 0x01, 0x07],
        &[0x5F, 0x2F, 0x00],
        &[0x79, 0x07, 0xDF, 0xFF, 0x7F, 0x00, 0x4F, 0x01, 0x09],
    ]);
    let bytes = cat(&[&[0x61, u8::try_from(inner.len()).unwrap()], &inner]);
    let apt = ApplicationProperties::parse(&bytes).unwrap();
    assert_eq!((apt.aid, apt.authority_aid), (&[0x07][..], &[0x09][..]));

    assert_eq!(
        DynamicAuthentication::parse(&[0x7C, 0x04, 0x9F, 0x81, 0x01, 0x00]),
        Err(UnknownTag(0x009F_8101))
    );
    // `1F` is the lowest second byte of a two-byte tag.
    assert_eq!(
        DynamicAuthentication::parse(&[0x7C, 0x03, 0x9F, 0x1F, 0x00]),
        Err(UnknownTag(0x9F1F))
    );
    for tag in [
        // second byte `00`, `1E` and `80`; a fourth tag byte
        &[0x9F, 0x00, 0x00][..],
        &[0x9F, 0x1E, 0x00],
        &[0x9F, 0x80, 0x01, 0x00],
        &[0x9F, 0x81, 0x81, 0x01, 0x00],
    ] {
        let bytes = cat(&[&[0x61, u8::try_from(tag.len()).unwrap()], tag]);
        assert_eq!(
            ApplicationProperties::parse(&bytes),
            Err(BadTag),
            "{tag:02X?}"
        );
    }
}

#[test]
fn constructed_apt_with_two_algorithm_templates_is_refused() {
    let ac: &[u8] = &[0xAC, 0x06, 0x80, 0x01, 0x11, 0x06, 0x01, 0x00];
    let inner = cat(&[&[0x4F, 0x01, 0x07, 0x79, 0x03, 0x4F, 0x01, 0x09], ac, ac]);
    let bytes = cat(&[&[0x61, u8::try_from(inner.len()).unwrap()], &inner]);
    assert_eq!(ApplicationProperties::parse(&bytes), Err(Duplicate(0xAC)));
}

#[test]
fn constructed_long_rsa_and_p384_keys_that_do_not_fit() {
    for len in [256, 383, 385] {
        let modulus = vec![1; len];
        let bytes = built(|o| {
            PublicKey::Rsa {
                modulus: &modulus,
                exponent: &[3],
            }
            .write(o)
        });
        assert_eq!(
            PublicKey::parse(MechanismId::Rsa3072, &bytes),
            Err(BadValue(0x81)),
            "{len}"
        );
    }
    let mut point = [0x04; 97];
    point[0] = 0x03;
    let bytes = built(|o| PublicKey::Ecc { point: &point }.write(o));
    assert_eq!(
        PublicKey::parse(MechanismId::EccP384, &bytes),
        Err(BadValue(0x86))
    );
}

#[test]
fn an_empty_aid_is_not_written() {
    let good = ApplicationProperties {
        aid: &PIV_AID,
        authority_aid: &PIV_RID,
        label: None,
        url: None,
        algorithms: None,
    };
    for apt in [
        ApplicationProperties { aid: &[], ..good },
        ApplicationProperties {
            authority_aid: &[],
            ..good
        },
    ] {
        let mut out = [0xAA; 64];
        assert_eq!(apt.write(&mut out), Err(BuildError::EmptyValue));
        assert_eq!(out, [0xAA; 64]);
    }
}

/// Constructed from Table 11 and Table 6: every mechanism without a parameter, and RSA with one.
#[test]
fn constructed_control_references_of_every_mechanism() {
    for (mechanism, id) in [
        (MechanismId::Rsa3072, 0x05),
        (MechanismId::Rsa2048, 0x07),
        (MechanismId::EccP256, 0x11),
        (MechanismId::EccP384, 0x14),
    ] {
        let request = ControlReference {
            mechanism,
            parameter: None,
        };
        let bytes = [0xAC, 0x03, 0x80, 0x01, id];
        assert_eq!(built(|o| request.write(o)), bytes);
        assert_eq!(ControlReference::parse(&bytes), Ok(request));
    }
    for (mechanism, id) in [(MechanismId::Rsa3072, 0x05), (MechanismId::Rsa2048, 0x07)] {
        let request = ControlReference {
            mechanism,
            parameter: Some(&[0x01, 0x00, 0x01]),
        };
        let bytes = [0xAC, 0x08, 0x80, 0x01, id, 0x81, 0x03, 0x01, 0x00, 0x01];
        assert_eq!(built(|o| request.write(o)), bytes);
        assert_eq!(ControlReference::parse(&bytes), Ok(request));
        // either order, and padding around the template
        let turned = [
            0x00, 0xAC, 0x08, 0x81, 0x03, 0x01, 0x00, 0x01, 0x80, 0x01, id, 0xFF,
        ];
        assert_eq!(ControlReference::parse(&turned), Ok(request));
    }
}

/// Constructed.
#[test]
fn constructed_control_references_that_are_refused() {
    let bad: [(&[u8], TemplateError); 13] = [
        (&[], Truncated),
        (&[0xAC, 0x00], Missing(0x80)),
        (&[0xAC, 0x03, 0x81, 0x01, 0x03], Missing(0x80)),
        (&[0xAD, 0x03, 0x80, 0x01, 0x11], WrongTemplate(0xAD)),
        (&[0xAC, 0x03, 0x80, 0x01, 0x06], BadValue(0x80)),
        (&[0xAC, 0x02, 0x80, 0x00], BadValue(0x80)),
        (&[0xAC, 0x04, 0x80, 0x02, 0x11, 0x00], BadValue(0x80)),
        (
            &[0xAC, 0x06, 0x80, 0x01, 0x11, 0x80, 0x01, 0x11],
            Duplicate(0x80),
        ),
        (
            &[
                0xAC, 0x09, 0x80, 0x01, 0x07, 0x81, 0x01, 0x03, 0x81, 0x01, 0x03,
            ],
            Duplicate(0x81),
        ),
        (
            &[0xAC, 0x06, 0x80, 0x01, 0x11, 0x82, 0x01, 0x00],
            UnknownTag(0x82),
        ),
        (&[0xAC, 0x05, 0x80, 0x01, 0x07, 0x81, 0x00], BadValue(0x81)),
        (
            &[0xAC, 0x06, 0x80, 0x01, 0x14, 0x81, 0x01, 0x03],
            BadValue(0x81),
        ),
        (&[0xAC, 0x03, 0x80, 0x01, 0x11, 0x01], TrailingData),
    ];
    for (bytes, error) in bad {
        assert_eq!(ControlReference::parse(bytes), Err(error), "{bytes:02X?}");
    }
}

/// What the parser refuses is not written.
#[test]
fn control_references_that_would_not_be_read_back_are_not_written() {
    let mut out = [0xAA; 16];
    for (mechanism, parameter, error) in [
        (MechanismId::Rsa2048, &[][..], BuildError::EmptyValue),
        (MechanismId::EccP256, &[3], BuildError::UnexpectedValue),
        (
            MechanismId::EccP384,
            &[1, 0, 1],
            BuildError::UnexpectedValue,
        ),
    ] {
        let request = ControlReference {
            mechanism,
            parameter: Some(parameter),
        };
        assert_eq!(request.write(&mut out), Err(error));
    }
    assert_eq!(out, [0xAA; 16]);
    let long = vec![3; 0x1_0000];
    let request = ControlReference {
        mechanism: MechanismId::Rsa3072,
        parameter: Some(&long),
    };
    assert_eq!(request.write(&mut out), Err(BuildError::TooLong));
}

/// An empty value is one the parser refuses.
#[test]
fn an_empty_public_key_value_is_not_written() {
    let mut out = [0xAA; 300];
    for key in [
        PublicKey::Rsa {
            modulus: &[1; 256],
            exponent: &[],
        },
        PublicKey::Rsa {
            modulus: &[],
            exponent: &[1, 0, 1],
        },
        PublicKey::Ecc { point: &[] },
    ] {
        assert_eq!(key.write(&mut out), Err(BuildError::EmptyValue));
    }
    assert_eq!(out, [0xAA; 300]);
}

/// CONSTRUCTED from the range SP 800-78-5 §3.1 prints.
#[test]
fn constructed_rsa_exponents_at_the_edges_of_the_range() {
    let largest = [0xFF; 32];
    let mut too_large = [0; 33];
    too_large[0] = 0x01;
    too_large[32] = 0x01;
    let mut padded = [0; 40];
    padded[8..].copy_from_slice(&largest);
    let inside: [&[u8]; 6] = [
        &[0x01, 0x00, 0x01],
        &[0x00, 0x01, 0x00, 0x01],
        &[0x01, 0x00, 0x03],
        &[0x01, 0x00, 0x00, 0x01],
        &largest,
        &padded,
    ];
    for exponent in inside {
        assert!(rsa_exponent_in_range(exponent), "{exponent:02X?}");
    }
    let outside: [&[u8]; 8] = [
        &[],
        &[0x00, 0x00],
        &[0x03],
        &[0xFF, 0xFF],
        &[0x00, 0xFF, 0xFF],
        &[0x01, 0x00, 0x00],
        &[0x01, 0x00, 0x02],
        &too_large,
    ];
    for exponent in outside {
        assert!(!rsa_exponent_in_range(exponent), "{exponent:02X?}");
    }
}

/// CONSTRUCTED from SP 800-73-5 Part 2 §3.1.1, Tables 3 and 5.
#[test]
fn constructed_secure_messaging_suite_of_the_property_template() {
    let suite = |ids: &[u8]| {
        ApplicationProperties {
            aid: &PIV_AID,
            authority_aid: &PIV_RID,
            label: None,
            url: None,
            algorithms: Algorithms::from_ids(ids),
        }
        .secure_messaging_suite()
    };
    assert_eq!(suite(&[]), Ok(None));
    assert_eq!(suite(&[0x07, 0x11, 0x99]), Ok(None));
    assert_eq!(suite(&[0x07, 0x27]), Ok(Some(CipherSuite::Cs2)));
    assert_eq!(suite(&[0x2E, 0x11]), Ok(Some(CipherSuite::Cs7)));
    assert_eq!(suite(&[0x27, 0x27]), Ok(Some(CipherSuite::Cs2)));
    assert_eq!(suite(&[0x27, 0x11, 0x2E]), Err(BadValue(0xAC)));
    assert_eq!(suite(&[0x2E, 0x27]), Err(BadValue(0xAC)));

    // The same rule on a template as a card would send it; the parser itself reads it.
    let bytes = cat(&[
        &[0x61, 0x21, 0x4F, 0x0B],
        &PIV_AID,
        &[0x79, 0x07, 0x4F, 0x05],
        &PIV_RID,
        &[
            0xAC, 0x09, 0x80, 0x01, 0x27, 0x80, 0x01, 0x2E, 0x06, 0x01, 0x00,
        ],
    ]);
    let read = ApplicationProperties::parse(&bytes).unwrap();
    assert_eq!(read.secure_messaging_suite(), Err(BadValue(0xAC)));
}
