//! Data-object table shape and cells. Public API only.
//!
//! The expected table below is a second, independent transcription of SP 800-73-5 Part 1 Table 3
//! (tag, OID, M/O/C) joined with Table 2 (container ID, read access), read from `pdftotext -raw`. The
//! retired certificates are listed as literals here, not computed, so the arithmetic tests are not
//! checking the formula against itself.

use piv_model::{
    Access, DATA_OBJECT_COUNT, DataObject, KeyRef, ObjectTag, Requirement, ResponseWrapper,
    RetiredSlot,
};

const fn r(n: u8) -> DataObject {
    match RetiredSlot::new(n) {
        Some(s) => DataObject::RetiredKeyManagementCert(s),
        None => panic!("slot out of range"),
    }
}

fn label(a: Access) -> &'static str {
    match a {
        Access::Always => "Always",
        Access::Never => "Never",
        Access::Pin => "PIN",
        Access::PinOrOcc => "PIN or OCC",
        Access::PinAlwaysOrOccAlways => "PIN Always or OCC Always",
        Access::Vci => "VCI",
        Access::VciAndPin => "VCI and PIN",
        Access::VciAndPinOrOcc => "VCI and (PIN or OCC)",
        Access::VciAndPinAlwaysOrOccAlways => "VCI and (PIN Always or OCC Always)",
        Access::SecureMessaging => "SM",
    }
}

fn moc(r: Requirement) -> char {
    match r {
        Requirement::Mandatory => 'M',
        Requirement::Conditional => 'C',
        Requirement::Optional => 'O',
    }
}

struct Exp {
    obj: DataObject,
    tag: Vec<u8>,
    container: u16,
    oid: &'static str,
    moc: char,
    contact: &'static str,
    contactless: &'static str,
}

fn e(
    obj: DataObject,
    tag: &[u8],
    container: u16,
    oid: &'static str,
    moc: char,
    contact: &'static str,
    contactless: &'static str,
) -> Exp {
    Exp {
        obj,
        tag: tag.to_vec(),
        container,
        oid,
        moc,
        contact,
        contactless,
    }
}

/// Part 1 Tables 2 and 3, in the order of Table 3.
#[allow(clippy::too_many_lines)] // a data table, one row per object
fn expected() -> Vec<Exp> {
    let mut v = vec![
        e(
            DataObject::CardCapability,
            &[0x5F, 0xC1, 0x07],
            0xDB00,
            "2.16.840.1.101.3.7.1.219.0",
            'M',
            "Always",
            "VCI",
        ),
        e(
            DataObject::Chuid,
            &[0x5F, 0xC1, 0x02],
            0x3000,
            "2.16.840.1.101.3.7.2.48.0",
            'M',
            "Always",
            "Always",
        ),
        e(
            DataObject::PivAuthCert,
            &[0x5F, 0xC1, 0x05],
            0x0101,
            "2.16.840.1.101.3.7.2.1.1",
            'M',
            "Always",
            "VCI",
        ),
        e(
            DataObject::Fingerprints,
            &[0x5F, 0xC1, 0x03],
            0x6010,
            "2.16.840.1.101.3.7.2.96.16",
            'M',
            "PIN",
            "VCI and PIN",
        ),
        e(
            DataObject::SecurityObject,
            &[0x5F, 0xC1, 0x06],
            0x9000,
            "2.16.840.1.101.3.7.2.144.0",
            'M',
            "Always",
            "VCI",
        ),
        e(
            DataObject::FacialImage,
            &[0x5F, 0xC1, 0x08],
            0x6030,
            "2.16.840.1.101.3.7.2.96.48",
            'M',
            "PIN",
            "VCI and PIN",
        ),
        e(
            DataObject::CardAuthCert,
            &[0x5F, 0xC1, 0x01],
            0x0500,
            "2.16.840.1.101.3.7.2.5.0",
            'M',
            "Always",
            "Always",
        ),
        e(
            DataObject::SignatureCert,
            &[0x5F, 0xC1, 0x0A],
            0x0100,
            "2.16.840.1.101.3.7.2.1.0",
            'C',
            "Always",
            "VCI",
        ),
        e(
            DataObject::KeyManagementCert,
            &[0x5F, 0xC1, 0x0B],
            0x0102,
            "2.16.840.1.101.3.7.2.1.2",
            'C',
            "Always",
            "VCI",
        ),
        e(
            DataObject::PrintedInfo,
            &[0x5F, 0xC1, 0x09],
            0x3001,
            "2.16.840.1.101.3.7.2.48.1",
            'O',
            "PIN or OCC",
            "VCI and (PIN or OCC)",
        ),
        e(
            DataObject::Discovery,
            &[0x7E],
            0x6050,
            "2.16.840.1.101.3.7.2.96.80",
            'O',
            "Always",
            "Always",
        ),
        e(
            DataObject::KeyHistory,
            &[0x5F, 0xC1, 0x0C],
            0x6060,
            "2.16.840.1.101.3.7.2.96.96",
            'O',
            "Always",
            "VCI",
        ),
    ];
    // Retired 1..=20 as printed in Tables 3 and 8: tags 5FC10D..5FC120, containers 0x1001..0x1014.
    let tags: [u8; 20] = [
        0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B,
        0x1C, 0x1D, 0x1E, 0x1F, 0x20,
    ];
    let containers: [u16; 20] = [
        0x1001, 0x1002, 0x1003, 0x1004, 0x1005, 0x1006, 0x1007, 0x1008, 0x1009, 0x100A, 0x100B,
        0x100C, 0x100D, 0x100E, 0x100F, 0x1010, 0x1011, 0x1012, 0x1013, 0x1014,
    ];
    let oids: [&str; 20] = [
        "2.16.840.1.101.3.7.2.16.1",
        "2.16.840.1.101.3.7.2.16.2",
        "2.16.840.1.101.3.7.2.16.3",
        "2.16.840.1.101.3.7.2.16.4",
        "2.16.840.1.101.3.7.2.16.5",
        "2.16.840.1.101.3.7.2.16.6",
        "2.16.840.1.101.3.7.2.16.7",
        "2.16.840.1.101.3.7.2.16.8",
        "2.16.840.1.101.3.7.2.16.9",
        "2.16.840.1.101.3.7.2.16.10",
        "2.16.840.1.101.3.7.2.16.11",
        "2.16.840.1.101.3.7.2.16.12",
        "2.16.840.1.101.3.7.2.16.13",
        "2.16.840.1.101.3.7.2.16.14",
        "2.16.840.1.101.3.7.2.16.15",
        "2.16.840.1.101.3.7.2.16.16",
        "2.16.840.1.101.3.7.2.16.17",
        "2.16.840.1.101.3.7.2.16.18",
        "2.16.840.1.101.3.7.2.16.19",
        "2.16.840.1.101.3.7.2.16.20",
    ];
    for i in 0..20 {
        let n = u8::try_from(i + 1).unwrap();
        v.push(e(
            r(n),
            &[0x5F, 0xC1, tags[i]],
            containers[i],
            oids[i],
            'O',
            "Always",
            "VCI",
        ));
    }
    v.push(e(
        DataObject::IrisImages,
        &[0x5F, 0xC1, 0x21],
        0x1015,
        "2.16.840.1.101.3.7.2.16.21",
        'O',
        "PIN",
        "VCI and PIN",
    ));
    v.push(e(
        DataObject::BitGroupTemplate,
        &[0x7F, 0x61],
        0x1016,
        "2.16.840.1.101.3.7.2.16.22",
        'O',
        "Always",
        "Always",
    ));
    v.push(e(
        DataObject::SecureMessagingCertSigner,
        &[0x5F, 0xC1, 0x22],
        0x1017,
        "2.16.840.1.101.3.7.2.16.23",
        'O',
        "Always",
        "Always",
    ));
    v.push(e(
        DataObject::PairingCode,
        &[0x5F, 0xC1, 0x23],
        0x1018,
        "2.16.840.1.101.3.7.2.16.24",
        'O',
        "PIN or OCC",
        "VCI and (PIN or OCC)",
    ));
    v
}

/// Vector 5, from the standard (Part 1 §3 opening paragraph: seven mandatory, two conditional, 27
/// optional; §4.2: thirty-six).
#[test]
fn object_table_has_36_entries_with_7_2_27_by_requirement() {
    assert_eq!(DATA_OBJECT_COUNT, 36);
    assert_eq!(DataObject::ALL.len(), 36);
    let count = |m: Requirement| {
        DataObject::ALL
            .iter()
            .filter(|o| o.requirement() == m)
            .count()
    };
    assert_eq!(count(Requirement::Mandatory), 7);
    assert_eq!(count(Requirement::Conditional), 2);
    assert_eq!(count(Requirement::Optional), 27);
}

/// Vector 5 (uniqueness part), constructed from the rule that tags, containers and OIDs identify an
/// object.
#[test]
fn tags_container_ids_and_oids_are_pairwise_unique() {
    for (i, a) in DataObject::ALL.iter().enumerate() {
        for b in &DataObject::ALL[i + 1..] {
            assert_ne!(a.tag(), b.tag(), "{a:?} {b:?}");
            assert_ne!(a.container_id(), b.container_id(), "{a:?} {b:?}");
            assert_ne!(a.oid(), b.oid(), "{a:?} {b:?}");
            assert_ne!(a, b);
        }
    }
}

/// Every cell of the 36-row table against the independent transcription. This is the test that catches
/// a swapped or shifted row (the hazard of the `-layout` extraction, Part 1 Table 3).
#[test]
fn every_row_of_tables_2_and_3_matches() {
    let expected = expected();
    assert_eq!(expected.len(), 36);
    for (i, x) in expected.iter().enumerate() {
        let o = x.obj;
        assert_eq!(DataObject::ALL[i], o, "row {i} is out of Table 3 order");
        assert_eq!(o.tag().as_bytes(), x.tag.as_slice(), "{o:?} tag");
        assert_eq!(o.container_id(), x.container, "{o:?} container");
        assert_eq!(o.oid(), x.oid, "{o:?} oid");
        assert_eq!(moc(o.requirement()), x.moc, "{o:?} M/O/C");
        assert_eq!(label(o.read_access().contact), x.contact, "{o:?} contact");
        assert_eq!(
            label(o.read_access().contactless),
            x.contactless,
            "{o:?} contactless"
        );
    }
}

/// Vector 3, from the standard (Part 1 §4.3: "the CHUID is identified ... by the three-byte identifier
/// '5FC102'").
#[test]
fn chuid_tag_is_5fc102_and_not_the_layout_text_5fc107() {
    assert_eq!(DataObject::Chuid.tag().as_bytes(), &[0x5F, 0xC1, 0x02]);
    assert_eq!(
        DataObject::CardCapability.tag().as_bytes(),
        &[0x5F, 0xC1, 0x07]
    );
    assert_eq!(
        DataObject::from_tag(&[0x5F, 0xC1, 0x02]),
        Some(DataObject::Chuid)
    );
    assert_eq!(DataObject::Chuid.container_id(), 0x3000);
}

/// Vector 4, from the standard (Part 1 Table 8: the row names carry the key reference).
#[test]
fn certificate_objects_map_to_the_key_references_the_standard_names() {
    let cases = [
        (DataObject::CardAuthCert, [0x5F, 0xC1, 0x01], 0x9E),
        (DataObject::PivAuthCert, [0x5F, 0xC1, 0x05], 0x9A),
        (DataObject::SignatureCert, [0x5F, 0xC1, 0x0A], 0x9C),
        (DataObject::KeyManagementCert, [0x5F, 0xC1, 0x0B], 0x9D),
    ];
    for (obj, tag, key) in cases {
        assert_eq!(obj.tag().as_bytes(), &tag);
        assert_eq!(obj.certificate_slot().map(KeyRef::value), Some(key));
        // and back again
        assert_eq!(KeyRef::new(key).and_then(KeyRef::certificate), Some(obj));
    }
    // Objects that are not certificates certify no key.
    assert_eq!(DataObject::Chuid.certificate_slot(), None);
    assert_eq!(DataObject::KeyHistory.certificate_slot(), None);
    assert_eq!(
        DataObject::SecureMessagingCertSigner.certificate_slot(),
        None
    );
}

/// Vector 6: endpoints from the standard (Table 8: slot 1 is '82', 0x1001, 5FC10D; slot 20 is '95',
/// 0x1014, 5FC120); the interior is the formula, checked against the literal table.
#[test]
fn retired_slot_arithmetic_holds_at_both_ends_and_between() {
    let first = RetiredSlot::new(1).unwrap();
    assert_eq!(first.key_ref().value(), 0x82);
    let o = DataObject::RetiredKeyManagementCert(first);
    assert_eq!(o.tag().as_bytes(), &[0x5F, 0xC1, 0x0D]);
    assert_eq!(o.container_id(), 0x1001);
    assert_eq!(o.oid(), "2.16.840.1.101.3.7.2.16.1");

    let last = RetiredSlot::new(20).unwrap();
    assert_eq!(last.key_ref().value(), 0x95);
    let o = DataObject::RetiredKeyManagementCert(last);
    assert_eq!(o.tag().as_bytes(), &[0x5F, 0xC1, 0x20]);
    assert_eq!(o.container_id(), 0x1014);
    assert_eq!(o.oid(), "2.16.840.1.101.3.7.2.16.20");

    for n in 1..=20u8 {
        let o = r(n);
        assert_eq!(o.certificate_slot().unwrap().value(), 0x81 + n);
        assert_eq!(o.tag().as_bytes(), &[0x5F, 0xC1, 0x0C + n]);
        assert_eq!(o.container_id(), 0x1000 + u16::from(n));
        assert_eq!(o.oid().rsplit('.').next().unwrap(), n.to_string());
    }
    // The Key History Object (5FC10C) is not retired slot 1.
    assert_eq!(DataObject::KeyHistory.tag().as_bytes(), &[0x5F, 0xC1, 0x0C]);
    assert_ne!(DataObject::KeyHistory, r(1));
    assert!(RetiredSlot::new(0).is_none());
    assert!(RetiredSlot::new(21).is_none());
}

/// The four OIDs for Iris, BIT, SMCS and Pairing. The design document assigned them by column order;
/// they were re-read from the raw text of Part 1 Table 3, where each sits on its own row.
#[test]
fn the_four_last_oids_read_from_their_rows_of_table_3() {
    assert_eq!(DataObject::IrisImages.oid(), "2.16.840.1.101.3.7.2.16.21");
    assert_eq!(
        DataObject::BitGroupTemplate.oid(),
        "2.16.840.1.101.3.7.2.16.22"
    );
    assert_eq!(
        DataObject::SecureMessagingCertSigner.oid(),
        "2.16.840.1.101.3.7.2.16.23"
    );
    assert_eq!(DataObject::PairingCode.oid(), "2.16.840.1.101.3.7.2.16.24");
}

/// Vector 7, from the standard (Part 2 §3.1.2 footnote 6).
#[test]
fn tag_list_lc_is_5_for_three_byte_tags_3_for_7e_and_4_for_7f61() {
    assert_eq!(DataObject::PivAuthCert.tag().tag_list_lc(), 5);
    assert_eq!(DataObject::Discovery.tag().tag_list_lc(), 3);
    assert_eq!(DataObject::BitGroupTemplate.tag().tag_list_lc(), 4);
    for o in DataObject::ALL {
        let n = o.tag().as_bytes().len();
        assert_eq!(usize::from(o.tag().tag_list_lc()), 2 + n);
    }
}

/// Vector 8, from the standard (Part 2 §3.1.2).
#[test]
fn only_7e_and_7f61_are_their_own_response_tag() {
    for o in DataObject::ALL {
        let own = matches!(o, DataObject::Discovery | DataObject::BitGroupTemplate);
        let want = if own {
            ResponseWrapper::OwnTag
        } else {
            ResponseWrapper::Tag53
        };
        assert_eq!(o.response_wrapper(), want, "{o:?}");
    }
}

#[test]
fn from_tag_inverts_tag_for_every_object_and_rejects_others() {
    for o in DataObject::ALL {
        assert_eq!(DataObject::from_tag(o.tag().as_bytes()), Some(o));
    }
    assert_eq!(DataObject::from_tag(&[]), None);
    assert_eq!(DataObject::from_tag(&[0x53]), None);
    assert_eq!(DataObject::from_tag(&[0x5F, 0xC1, 0x04]), None);
    assert_eq!(DataObject::from_tag(&[0x5F, 0xC1, 0x24]), None);
    assert_eq!(DataObject::from_tag(&[0x7F, 0x60]), None);
}

#[test]
fn object_tag_from_bytes_accepts_one_to_three_bytes_only() {
    assert!(ObjectTag::from_bytes(&[]).is_none());
    assert!(ObjectTag::from_bytes(&[1, 2, 3, 4]).is_none());
    assert_eq!(
        ObjectTag::from_bytes(&[0x7E]),
        Some(DataObject::Discovery.tag())
    );
}

#[test]
fn names_are_distinct_and_non_empty() {
    for (i, a) in DataObject::ALL.iter().enumerate() {
        assert_ne!(a.name(), "");
        for b in &DataObject::ALL[i + 1..] {
            assert_ne!(a.name(), b.name());
        }
    }
    assert_eq!(DataObject::Chuid.name(), "Card Holder Unique Identifier");
}
