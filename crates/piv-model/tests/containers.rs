//! Container capacities (Part 1 Table 8) and container elements (Tables 9 to 44). Public API only.
//!
//! Both tables below are second, independent transcriptions made from the font runs of the PDF, not from the
//! text extraction: in the extracted text the footnote markers are glued to the figures (`185619`), while
//! in the PDF a marker is a run at 6.5 pt and the figure a run at 10 pt. Tests labelled "from the standard"
//! compare against those transcriptions; tests labelled "constructed" check a relation the standard does
//! not print.

use piv_model::{DataObject, Element, ElementType, MaxBytesNote, Requirement, RetiredSlot};

fn retired(n: u8) -> DataObject {
    DataObject::RetiredKeyManagementCert(RetiredSlot::new(n).unwrap())
}

/// From the standard: Part 1 Table 8, "Container Minimum Capacity (Bytes)", keyed by the container ID
/// column (not by the order of the crate's own table).
const TABLE_8: [(u16, u16); 36] = [
    (0xDB00, 170),
    (0x3000, 2881),
    (0x0101, 1857),
    (0x6010, 4006),
    (0x9000, 1336),
    (0x6030, 12710),
    (0x0500, 1857),
    (0x0100, 1857),
    (0x0102, 1857),
    (0x3001, 245),
    (0x6050, 19),
    (0x6060, 128),
    (0x1001, 1895),
    (0x1002, 1895),
    (0x1003, 1895),
    (0x1004, 1895),
    (0x1005, 1895),
    (0x1006, 1895),
    (0x1007, 1895),
    (0x1008, 1895),
    (0x1009, 1895),
    (0x100A, 1895),
    (0x100B, 1895),
    (0x100C, 1895),
    (0x100D, 1895),
    (0x100E, 1895),
    (0x100F, 1895),
    (0x1010, 1895),
    (0x1011, 1895),
    (0x1012, 1895),
    (0x1013, 1895),
    (0x1014, 1895),
    (0x1015, 7106),
    (0x1016, 65),
    (0x1017, 2471),
    (0x1018, 12),
];

/// From the standard: Table 8, every row.
#[test]
fn every_capacity_of_table_8_matches() {
    assert_eq!(TABLE_8.len(), DataObject::ALL.len());
    for (id, cap) in TABLE_8 {
        let o = DataObject::ALL
            .iter()
            .find(|o| o.container_id() == id)
            .unwrap_or_else(|| panic!("no object with container {id:#06X}"));
        assert_eq!(o.min_capacity(), cap, "{} ({id:#06X})", o.name());
    }
}

/// Which elements an expected row has: (tag, type, max, flags) where the flags are `z` for "0 or N", `o`
/// for "(Optional)", `c` for "(Conditional)", `r` for a "recommended length" footnote and `u` for the
/// broken footnote marker of Tables 39 and 40.
type Row = (u16, ElementType, u16, &'static str);

use ElementType::{Date, Fixed, FixedText, Lrc, Text, Variable};

const EDC: Row = (0xFE, Lrc, 0, "");

fn check(o: DataObject, expect: &[Row]) {
    let got: &[Element] = o.elements();
    assert_eq!(got.len(), expect.len(), "{} element count", o.name());
    for (g, (tag, ty, max, flags)) in got.iter().zip(expect) {
        let what = format!("{} tag {:#06X}", o.name(), tag);
        assert_eq!(g.tag, *tag, "{what}");
        assert_eq!(g.value_type, *ty, "{what}");
        assert_eq!(g.max_bytes, *max, "{what}");
        assert_eq!(g.may_be_empty, flags.contains('z'), "{what} zero-or");
        let presence = if flags.contains('o') {
            Requirement::Optional
        } else if flags.contains('c') {
            Requirement::Conditional
        } else {
            Requirement::Mandatory
        };
        assert_eq!(g.presence, presence, "{what} presence");
        let note = if flags.contains('r') {
            MaxBytesNote::Recommended
        } else if flags.contains('u') {
            MaxBytesNote::Unread
        } else {
            MaxBytesNote::None
        };
        assert_eq!(g.note, note, "{what} note");
    }
}

/// From the standard: Tables 9 to 15.
#[test]
fn element_tables_9_to_15_match() {
    // Table 9.
    check(
        DataObject::CardCapability,
        &[
            (0xF0, Fixed, 21, "z"),
            (0xF1, Fixed, 1, "z"),
            (0xF2, Fixed, 1, "z"),
            (0xF3, Variable, 128, ""),
            (0xF4, Fixed, 1, "z"),
            (0xF5, Fixed, 1, ""),
            (0xF6, Fixed, 17, "z"),
            (0xF7, Fixed, 0, ""),
            (0xFA, Fixed, 0, ""),
            (0xFB, Fixed, 0, ""),
            (0xFC, Fixed, 0, ""),
            (0xFD, Fixed, 0, ""),
            EDC,
        ],
    );
    // Table 10.
    check(
        DataObject::Chuid,
        &[
            (0x30, Fixed, 25, ""),
            (0x34, Fixed, 16, ""),
            (0x35, Date, 8, ""),
            (0x36, Fixed, 16, "o"),
            (0x3E, Variable, 2816, ""),
            EDC,
        ],
    );
    // Tables 11, 16, 17, 18.
    for o in [
        DataObject::PivAuthCert,
        DataObject::SignatureCert,
        DataObject::KeyManagementCert,
        DataObject::CardAuthCert,
    ] {
        check(o, &[(0x70, Variable, 1856, "r"), (0x71, Fixed, 1, ""), EDC]);
    }
    // Table 12.
    check(
        DataObject::Fingerprints,
        &[(0xBC, Variable, 4000, "r"), EDC],
    );
    // Table 13.
    check(
        DataObject::SecurityObject,
        &[(0xBA, Variable, 30, ""), (0xBB, Variable, 1298, ""), EDC],
    );
    // Table 14.
    check(
        DataObject::FacialImage,
        &[(0xBC, Variable, 12704, "r"), EDC],
    );
    // Table 15.
    check(
        DataObject::PrintedInfo,
        &[
            (0x01, Text, 125, ""),
            (0x02, Text, 20, ""),
            (0x04, Date, 9, ""),
            (0x05, Text, 20, ""),
            (0x06, FixedText, 15, ""),
            (0x07, Text, 20, "o"),
            (0x08, Text, 20, "o"),
            EDC,
        ],
    );
}

/// From the standard: Tables 19 to 44, with the shape of Tables 21 to 40.
#[test]
fn element_tables_19_to_44_match() {
    // Table 19.
    check(
        DataObject::Discovery,
        &[(0x4F, Fixed, 12, ""), (0x5F2F, Fixed, 2, "")],
    );
    // Table 20: keysWithOffCardCerts is 1 byte; "124" in the extracted text is 1 and footnote 24.
    check(
        DataObject::KeyHistory,
        &[
            (0xC1, Fixed, 1, ""),
            (0xC2, Fixed, 1, ""),
            (0xF3, Variable, 118, "c"),
            EDC,
        ],
    );
    // Tables 21 to 40: footnotes 23, 26, 27, 28 say "recommended"; Tables 39 and 40 print a broken
    // cross-reference where the marker belongs.
    for n in 1..=20u8 {
        let flags = if n >= 19 { "u" } else { "r" };
        check(
            retired(n),
            &[
                (0x70, Variable, 1856, flags),
                (0x71, Fixed, 1, ""),
                (0x72, Variable, 38, "o"),
                EDC,
            ],
        );
    }
    // Table 41.
    check(DataObject::IrisImages, &[(0xBC, Variable, 7100, "r"), EDC]);
    // Table 42.
    check(
        DataObject::BitGroupTemplate,
        &[
            (0x02, Fixed, 1, ""),
            (0x7F60, Variable, 28, ""),
            (0x7F60, Variable, 28, "o"),
        ],
    );
    // Table 43: no marker on the certificate row.
    check(
        DataObject::SecureMessagingCertSigner,
        &[
            (0x70, Variable, 1856, ""),
            (0x71, Fixed, 1, ""),
            (0x7F21, Variable, 601, "c"),
            EDC,
        ],
    );
    // Table 44.
    check(DataObject::PairingCode, &[(0x99, FixedText, 8, ""), EDC]);
}

/// Constructed: the capacity equals the sum of the "Max. Bytes" of the elements for the CCC, the CHUID,
/// the four certificates and the retired certificates (170, 2881, 1857, 1895). This is how a glued
/// footnote digit would show up (reading `185619` or `124` would break it). It is an observation, not a
/// rule: the Fingerprints container is 4006 where its elements sum to 4000, so the relation is asserted
/// only where it holds.
#[test]
fn capacity_equals_the_element_sum_where_the_tables_agree() {
    let sum = |o: DataObject| -> u32 {
        o.elements()
            .iter()
            .map(|e| u32::from(e.max_bytes))
            .sum::<u32>()
    };
    for o in [
        DataObject::CardCapability,
        DataObject::Chuid,
        DataObject::PivAuthCert,
        DataObject::SignatureCert,
        DataObject::KeyManagementCert,
        DataObject::CardAuthCert,
        retired(1),
        retired(20),
    ] {
        assert_eq!(sum(o), u32::from(o.min_capacity()), "{}", o.name());
    }
    // Where it does not hold, the capacity is the larger figure.
    assert_eq!(sum(DataObject::Fingerprints), 4000);
    assert_eq!(DataObject::Fingerprints.min_capacity(), 4006);
    assert_eq!(sum(DataObject::KeyHistory), 120);
    assert_eq!(DataObject::KeyHistory.min_capacity(), 128);
}

/// Constructed: every container that has an Error Detection Code has it last, with length 0 and type LRC
/// ("the length of the TLV value is set to 0 bytes", the note after Table 10), and the container has at
/// most one.
#[test]
fn error_detection_code_is_last_and_empty() {
    for o in DataObject::ALL {
        let els = o.elements();
        let n = els.iter().filter(|e| e.tag == 0xFE).count();
        assert!(n <= 1, "{}", o.name());
        if n == 1 {
            let last = els.last().unwrap();
            assert_eq!(last.tag, 0xFE);
            assert_eq!(last.value_type, ElementType::Lrc);
            assert_eq!(last.max_bytes, 0);
        }
    }
}
