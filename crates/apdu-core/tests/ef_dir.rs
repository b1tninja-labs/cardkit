//! EF.DIR application templates and the commands of ISO/IEC 7816-4:2005 §8.2.1.3 (Table 91), §8.2.2.2, §8.2.2.3,
//! §8.3 and §8.4, read from the PDF with `pdftotext -raw`. Every byte vector is `constructed`: the standard prints
//! no EF.DIR content.

use apdu_core::{
    AppSelection, ApplicationTemplate, CardServiceData, DirEntry, DirError, EfDir, Form, PathError,
    PathTarget, SelectionError, Tlv, TlvError, read_dir_atr, select_by_df_name, select_path,
};

fn encode(c: &apdu_core::Command<'_>) -> Vec<u8> {
    let mut out = [0u8; 300];
    let n = c.encode_into(Form::Short, &mut out).unwrap();
    out[..n].to_vec()
}

const AID: [u8; 7] = [0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00];

#[test]
fn a_template_has_one_and_only_one_application_identifier() {
    // 61 { 4F aid, 50 "PIV", 51 3F00 5000, 5F50 "u" }
    let mut v = vec![0x4F, 0x07];
    v.extend_from_slice(&AID);
    v.extend_from_slice(&[
        0x50, 0x03, b'P', b'I', b'V', 0x51, 0x04, 0x3F, 0x00, 0x50, 0x00,
    ]);
    v.extend_from_slice(&[0x5F, 0x50, 0x01, b'u']);
    let t = ApplicationTemplate::from_value(&v).unwrap();
    assert_eq!(t.aid(), AID);
    assert_eq!(t.label(), Some(&b"PIV"[..]));
    assert_eq!(t.file_reference(), Some(&[0x3F, 0x00, 0x50, 0x00][..]));
    assert_eq!(t.url(), Some(&b"u"[..]));

    assert_eq!(
        ApplicationTemplate::from_value(&[0x50, 0x01, b'x']),
        Err(DirError::NoApplicationIdentifier)
    );
    assert_eq!(
        ApplicationTemplate::from_value(&[0x4F, 0x01, 0xA0, 0x4F, 0x01, 0xA1]),
        Err(DirError::SeveralApplicationIdentifiers)
    );
    assert_eq!(
        ApplicationTemplate::from_value(&[0x4F, 0x05, 0xA0]),
        Err(DirError::Tlv(TlvError::Truncated))
    );
    assert_eq!(
        ApplicationTemplate::from_tlv(Tlv {
            tag: 0x62,
            value: &[0x4F, 0x00]
        }),
        Err(DirError::NotATemplate(0x62))
    );
}

#[test]
fn an_aid_inside_a_nested_template_is_not_the_templates_aid() {
    // 61 { 61 { 4F A0 } }: "61 Set of application-related data objects" nests; the outer has no 4F of its own
    assert_eq!(
        ApplicationTemplate::from_value(&[0x61, 0x03, 0x4F, 0x01, 0xA0]),
        Err(DirError::NoApplicationIdentifier)
    );
}

#[test]
fn ef_dir_is_templates_and_bare_aids_in_any_order() {
    let ef = [
        0x4F, 0x02, 0xA0, 0x01, // bare AID
        0x61, 0x06, 0x4F, 0x02, 0xA0, 0x02, 0x50, 0x00, // template
        0x00, 0x00, // padding left by an erased object
        0x70, 0x01, 0xFF, // some other object
        0x61, 0x00, // a template with no AID: an error, the next entry still comes
        0x4F, 0x01, 0xA3,
    ];
    let got: Vec<_> = EfDir::new(&ef).entries().collect();
    let [bare, template, other, broken, last] = got.as_slice() else {
        panic!("{got:?}");
    };
    assert_eq!(*bare, Ok(DirEntry::Aid(&[0xA0, 0x01])));
    match template {
        Ok(DirEntry::Template(tpl)) => {
            assert_eq!(tpl.aid(), [0xA0, 0x02]);
            assert_eq!(tpl.label(), Some(&[][..]));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        *other,
        Ok(DirEntry::Other(Tlv {
            tag: 0x70,
            value: &[0xFF]
        }))
    );
    assert_eq!(*broken, Err(DirError::NoApplicationIdentifier));
    assert_eq!(*last, Ok(DirEntry::Aid(&[0xA3])));
}

#[test]
fn selection_follows_the_three_cases_of_8_2_2_3() {
    fn sel(v: &[u8]) -> Result<AppSelection<'_>, SelectionError> {
        ApplicationTemplate::from_value(v).unwrap().selection()
    }
    // AID alone: DF name
    assert_eq!(sel(&[0x4F, 0x01, 0xA0]), Ok(AppSelection::DfName));
    // AID and a file reference of two or more bytes: by path
    assert_eq!(
        sel(&[0x4F, 0x01, 0xA0, 0x51, 0x02, 0x7F, 0x01]),
        Ok(AppSelection::Path(&[0x7F, 0x01]))
    );
    // AID and commands: by the commands
    assert_eq!(
        sel(&[0x4F, 0x01, 0xA0, 0x52, 0x01, 0x00]),
        Ok(AppSelection::Commands)
    );
    // outside the three cases
    assert_eq!(
        sel(&[0x4F, 0x01, 0xA0, 0x51, 0x01, 0xF0]),
        Err(SelectionError::ShortFileReference)
    );
    assert_eq!(
        sel(&[0x4F, 0x01, 0xA0, 0x51, 0x00]),
        Err(SelectionError::ShortFileReference)
    );
    assert_eq!(
        sel(&[0x4F, 0x01, 0xA0, 0x51, 0x02, 0x7F, 0x01, 0x52, 0x01, 0x00]),
        Err(SelectionError::PathAndCommands)
    );
}

#[test]
fn commands_to_perform_come_in_the_order_presented() {
    let t = ApplicationTemplate::from_value(&[
        0x4F, 0x01, 0xA0, 0x52, 0x02, 0x01, 0x02, 0x50, 0x00, 0x52, 0x01, 0x09,
    ])
    .unwrap();
    let got: Vec<_> = t.command_apdus().collect();
    assert_eq!(got, [&[0x01, 0x02][..], &[0x09][..]]);
}

#[test]
fn select_by_aid_is_00a4_0400_first_and_0402_after() {
    let first = encode(&select_by_df_name(&AID, true));
    assert_eq!(
        first,
        [&[0x00, 0xA4, 0x04, 0x00, 0x07][..], &AID[..]].concat()
    );
    let next = encode(&select_by_df_name(&AID, false));
    assert_eq!(next[..4], [0x00, 0xA4, 0x04, 0x02]);
    let t = ApplicationTemplate::from_value(&[0x4F, 0x02, 0xA0, 0x01]).unwrap();
    assert_eq!(
        encode(&t.select_by_aid(true)),
        [0x00, 0xA4, 0x04, 0x00, 0x02, 0xA0, 0x01]
    );
}

#[test]
fn a_path_is_selected_pair_by_pair_and_an_ef_ends_with_p1_02() {
    let path = [0x3F, 0x00, 0x50, 0x00, 0x2F, 0x01];
    let ef: Vec<_> = select_path(&path, PathTarget::Ef)
        .unwrap()
        .map(|c| encode(&c))
        .collect();
    assert_eq!(
        ef,
        [
            vec![0x00, 0xA4, 0x01, 0x00, 0x02, 0x3F, 0x00],
            vec![0x00, 0xA4, 0x01, 0x00, 0x02, 0x50, 0x00],
            vec![0x00, 0xA4, 0x02, 0x00, 0x02, 0x2F, 0x01],
        ]
    );
    let df: Vec<_> = select_path(&path, PathTarget::Df)
        .unwrap()
        .map(|c| encode(&c))
        .collect();
    assert!(df.iter().all(|c| c[2] == 0x01));
    assert_eq!(df.len(), 3);
    assert_eq!(
        select_path(&[], PathTarget::Df).err(),
        Some(PathError::TooShort)
    );
    assert_eq!(
        select_path(&[0x50, 0x00, 0x2F, 0x01, 0x01], PathTarget::Ef).err(),
        Some(PathError::Qualified)
    );
}

#[test]
fn the_access_method_of_the_card_service_data_byte_picks_the_read_command() {
    // Table 85 bits 4 to 2: 100 READ BINARY, 000 READ RECORD(S), 010 GET DATA
    let read = |csd: u8| read_dir_atr(CardServiceData(csd).dir_atr_access()).map(|c| encode(&c));
    assert_eq!(read(0b0000_1000), Some(vec![0x00, 0xB0, 0x00, 0x00, 0x00]));
    assert_eq!(read(0b0000_0000), Some(vec![0x00, 0xB2, 0x00, 0x05, 0x00]));
    assert_eq!(read(0b0000_0100), Some(vec![0x00, 0xCA, 0x00, 0x00, 0x00]));
    // every other value is reserved
    for csd in [
        0b0000_0010u8,
        0b0000_0110,
        0b0000_1010,
        0b0000_1100,
        0b0000_1110,
    ] {
        assert_eq!(read(csd), None, "{csd:08b}");
    }
}

#[test]
fn ff_padding_between_entries_is_skipped_by_default() {
    // constructed: two entries with erased bytes left as FF before, between and after them (§5.2.2.1: FF is
    // invalid as a first tag byte and used for padding unless the data coding byte says otherwise)
    let ef = [
        0xFF, 0x4F, 0x01, 0xA0, 0xFF, 0xFF, 0x00, 0xFF, 0x4F, 0x01, 0xA1, 0xFF, 0xFF, 0xFF,
    ];
    let got: Vec<_> = EfDir::new(&ef).entries().collect();
    assert_eq!(
        got,
        [Ok(DirEntry::Aid(&[0xA0])), Ok(DirEntry::Aid(&[0xA1]))]
    );
}

#[test]
fn ff_starts_a_tag_only_when_the_data_coding_byte_declares_it() {
    // constructed: FF 20 00 is an empty long private constructed object for a card that declares FF valid
    // (Table 87, bit 5), and padding before the tag 20 otherwise
    let bytes = [0xFF, 0x20, 0x00];
    let declared: Vec<_> = apdu_core::tlv_objects(&bytes).with_ff_tags().collect();
    assert_eq!(
        declared,
        [Ok(Tlv {
            tag: 0xFF20,
            value: &[]
        })]
    );
    let default: Vec<_> = apdu_core::tlv_objects(&bytes).collect();
    assert_eq!(
        default,
        [Ok(Tlv {
            tag: 0x20,
            value: &[]
        })]
    );
}

#[test]
fn an_application_identifier_has_one_to_sixteen_bytes() {
    // constructed: §8.2.1.2 "consists of up to sixteen bytes", with a category in bits 8 to 5 of the first byte
    let longest = [0xF0; 16];
    let too_long = [0xF0; 17];
    let template = |aid: &[u8]| {
        let mut v = vec![0x4F, u8::try_from(aid.len()).unwrap()];
        v.extend_from_slice(aid);
        v
    };
    assert!(ApplicationTemplate::from_value(&template(&longest)).is_ok());
    for aid in [&too_long[..], &[]] {
        let v = template(aid);
        assert!(
            ApplicationTemplate::from_value(&v).is_err(),
            "{}",
            aid.len()
        );
        // the same value as a bare object in EF.DIR
        let got: Vec<_> = EfDir::new(&v).entries().collect();
        assert!(matches!(got[..], [Err(_)]), "{got:?}");
    }
}

/// §8.2.2.3 says a file reference of two or more bytes is selected by path "according to 8.3", so whatever
/// `selection()` calls a path `select_path` takes. Constructed.
#[test]
fn a_two_byte_file_reference_classed_as_a_path_can_be_selected() {
    let template = ApplicationTemplate::from_value(&[0x4F, 0x01, 0xA0, 0x51, 0x02, 0x7F, 0x01]);
    let Ok(AppSelection::Path(path)) = template.unwrap().selection() else {
        panic!("a two-byte file reference selects by path");
    };
    for (target, p1) in [(PathTarget::Df, 0x01), (PathTarget::Ef, 0x02)] {
        let commands: Vec<_> = select_path(path, target)
            .unwrap()
            .map(|c| encode(&c))
            .collect();
        assert_eq!(commands, [vec![0x00, 0xA4, p1, 0x00, 0x02, 0x7F, 0x01]]);
    }
}
