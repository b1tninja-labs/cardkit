//! The file control parameters (tag `82` with the data coding byte of Table 87, tag `8A`), the life cycle status
//! byte, the initial access data of §8.1.2, EF.ATR and the BER-TLV reader, against ISO/IEC 7816-4:2005 §5.2.2,
//! §5.3.3, §8.1.1, §8.1.2 and §8.2.1.1, read from the PDF with `pdftotext -raw` (Tables 13, 14 and 89 also against
//! `-layout`). The expected values of Tables 13 and 14 are typed from those tables, row by row, in the test
//! itself. Every byte vector is `constructed`: the standard prints no file control information of a card.

use apdu_core::{
    CompactObject, DataCodingByte, EF_ATR_PATH, EF_DIR_PATH, EF_DIR_SHORT_ID, EfAtr, EfCategory,
    EfStructure, FcpError, FileControlParameters, FileDescriptor, FileDescriptorByte, FileType,
    Form, Historical, InitialAccess, InitialAccessError, LifeCycle, ObjectKind, Tlv, TlvError,
    WriteBehaviour, tlv_objects,
};

// ---- Table 13, life cycle status byte ----

#[test]
fn table_13_every_byte_value() {
    use LifeCycle as L;
    // 00..0F typed from the rows: 00 none; 01 creation; 03 initialisation; 0000 01-1 operational (activated);
    // 0000 01-0 operational (deactivated); 0000 11-- termination; the rest of 00..0F reserved
    let interindustry = [
        L::NoInformation,          // 00
        L::Creation,               // 01
        L::Reserved(0x02),         // 02
        L::Initialisation,         // 03
        L::OperationalDeactivated, // 04
        L::OperationalActivated,   // 05
        L::OperationalDeactivated, // 06
        L::OperationalActivated,   // 07
        L::Reserved(0x08),         // 08
        L::Reserved(0x09),         // 09
        L::Reserved(0x0A),         // 0A
        L::Reserved(0x0B),         // 0B
        L::Termination,            // 0C
        L::Termination,            // 0D
        L::Termination,            // 0E
        L::Termination,            // 0F
    ];
    for (byte, want) in (0u8..=0x0F).zip(interindustry) {
        assert_eq!(LifeCycle::from_byte(byte), want, "{byte:02X}");
    }
    // '10' to 'FF' are proprietary
    for byte in 0x10..=0xFFu8 {
        assert_eq!(
            LifeCycle::from_byte(byte),
            L::Proprietary(byte),
            "{byte:02X}"
        );
    }
}

// ---- Table 14, file descriptor byte ----

#[test]
fn table_14_rows() {
    use EfCategory as C;
    use EfStructure as S;
    let ef = |category, structure| {
        Some(FileType::Ef {
            category,
            structure,
        })
    };
    // (byte, shareable, type); byte = b8..b1 as printed in the row with the "-" cells set to 0
    let rows = [
        (0b0011_1000, false, Some(FileType::Df)),
        (0b0111_1000, true, Some(FileType::Df)),
        (0b0000_0000, false, ef(C::Working, S::NoInformation)),
        (0b0000_0001, false, ef(C::Working, S::Transparent)),
        (0b0000_0010, false, ef(C::Working, S::LinearFixed)),
        (0b0000_0011, false, ef(C::Working, S::LinearFixedTlv)),
        (0b0000_0100, false, ef(C::Working, S::LinearVariable)),
        (0b0000_0101, false, ef(C::Working, S::LinearVariableTlv)),
        (0b0000_0110, false, ef(C::Working, S::CyclicFixed)),
        (0b0000_0111, false, ef(C::Working, S::CyclicFixedTlv)),
        (0b0100_1001, true, ef(C::Internal, S::Transparent)),
        (0b0001_0001, false, ef(C::Proprietary, S::Transparent)),
        (0b0011_0111, false, ef(C::Proprietary, S::CyclicFixedTlv)),
        (0b0010_1010, false, ef(C::Proprietary, S::LinearFixed)),
        (0b0011_1001, false, Some(FileType::BerTlvEf)),
        (0b0111_1001, true, Some(FileType::BerTlvEf)),
        (0b0011_1010, false, Some(FileType::SimpleTlvEf)),
    ];
    for (byte, shareable, want) in rows {
        let d = FileDescriptorByte(byte);
        assert_eq!(d.file_type(), want, "{byte:08b}");
        assert_eq!(d.shareable(), shareable, "{byte:08b}");
    }
}

#[test]
fn table_14_every_other_value_is_reserved() {
    for byte in 0..=0xFFu8 {
        let d = FileDescriptorByte(byte);
        let low6 = byte & 0x3F;
        let reserved = byte & 0x80 != 0 || (0x3B..=0x3F).contains(&low6);
        assert_eq!(d.file_type().is_none(), reserved, "{byte:08b}");
    }
}

// ---- tag 82 and Table 87 inside the file control parameters ----

#[test]
fn tag_82_has_the_five_shapes_of_table_12() {
    let dc = Some(DataCodingByte(0x21));
    let fd = |dc, max, n| FileDescriptor {
        descriptor: FileDescriptorByte(0x02),
        data_coding: dc,
        max_record_size: max,
        record_count: n,
    };
    assert_eq!(FileDescriptor::parse(&[0x02]), Ok(fd(None, None, None)));
    assert_eq!(FileDescriptor::parse(&[0x02, 0x21]), Ok(fd(dc, None, None)));
    assert_eq!(
        FileDescriptor::parse(&[0x02, 0x21, 0x28]),
        Ok(fd(dc, Some(0x28), None))
    );
    assert_eq!(
        FileDescriptor::parse(&[0x02, 0x21, 0x01, 0x28]),
        Ok(fd(dc, Some(0x0128), None))
    );
    assert_eq!(
        FileDescriptor::parse(&[0x02, 0x21, 0x01, 0x28, 0x05]),
        Ok(fd(dc, Some(0x0128), Some(5)))
    );
    assert_eq!(
        FileDescriptor::parse(&[0x02, 0x21, 0x01, 0x28, 0x02, 0x03]),
        Ok(fd(dc, Some(0x0128), Some(0x0203)))
    );
    for len in [0usize, 7, 8] {
        assert_eq!(
            FileDescriptor::parse(&vec![0x02; len]),
            Err(FcpError::BadLength { tag: 0x82, len })
        );
    }
}

#[test]
fn the_data_coding_byte_inside_tag_82_is_table_87() {
    // 0xA5: bit 8 TLV EFs supported, bits 7 6 = 01 proprietary write, bit 5 = 0, bits 4 to 1 = 0101 (32 quartets)
    let d = FileDescriptor::parse(&[0x01, 0xA5]).unwrap();
    let dc = d.data_coding.unwrap();
    assert!(dc.tlv_efs_supported());
    assert_eq!(dc.write_behaviour(), WriteBehaviour::Proprietary);
    assert!(!dc.ff_is_valid_tag_start());
    assert_eq!(dc.data_unit_quartets(), 32);
    // 0x5F: bit 8 clear, bits 7 6 = 10 (write OR), bit 5 set, bits 4 to 1 = 1111
    let d = FileDescriptor::parse(&[0x01, 0x5F]).unwrap();
    let dc = d.data_coding.unwrap();
    assert!(!dc.tlv_efs_supported());
    assert_eq!(dc.write_behaviour(), WriteBehaviour::Or);
    assert!(dc.ff_is_valid_tag_start());
    assert_eq!(dc.data_unit_quartets(), 32_768);
}

/// `62 L { 83 02 2F 01 | 82 05 42 21 00 28 05 | 8A 01 05 | A5 03 01 02 03 }`
const FCP: [u8; 24] = [
    0x62, 0x16, 0x83, 0x02, 0x2F, 0x01, 0x82, 0x05, 0x42, 0x21, 0x00, 0x28, 0x05, 0x8A, 0x01, 0x05,
    0xA5, 0x03, 0x01, 0x02, 0x03, 0x80, 0x01, 0xFF,
];

#[test]
fn a_select_response_gives_its_descriptor_and_life_cycle_whatever_precedes_them() {
    // constructed; the trailing 80 01 FF is inside the template: its length byte 16 covers 22 bytes
    let fcp = FileControlParameters::from_template(&FCP).unwrap().unwrap();
    let d = fcp.file_descriptor().unwrap().unwrap();
    assert_eq!(d.descriptor, FileDescriptorByte(0x42));
    assert!(d.descriptor.shareable());
    assert_eq!(
        d.descriptor.file_type(),
        Some(FileType::Ef {
            category: EfCategory::Working,
            structure: EfStructure::LinearFixed
        })
    );
    assert_eq!(d.data_coding, Some(DataCodingByte(0x21)));
    assert_eq!(d.max_record_size, Some(0x28));
    assert_eq!(d.record_count, Some(5));
    assert_eq!(
        fcp.life_cycle().unwrap(),
        Some(LifeCycle::OperationalActivated)
    );
    assert_eq!(fcp.object(0x83).unwrap(), Some(&[0x2F, 0x01][..]));
    assert_eq!(fcp.object(0x84).unwrap(), None);
}

#[test]
fn a_response_that_is_not_an_fcp_template_is_not_unwrapped() {
    // 6F is the FCI template, 64 the FMD template
    assert_eq!(
        FileControlParameters::from_template(&[0x6F, 0x00]),
        Ok(None)
    );
    assert_eq!(
        FileControlParameters::from_template(&[0x64, 0x00]),
        Ok(None)
    );
    assert_eq!(FileControlParameters::from_template(&[]), Ok(None));
    assert_eq!(
        FileControlParameters::from_template(&[0x62, 0x05, 0x00]),
        Err(TlvError::Truncated)
    );
}

#[test]
fn a_life_cycle_object_of_the_wrong_length_is_refused() {
    let fcp = FileControlParameters::new(&[0x8A, 0x02, 0x05, 0x05]);
    assert_eq!(
        fcp.life_cycle(),
        Err(FcpError::BadLength { tag: 0x8A, len: 2 })
    );
    assert_eq!(FileControlParameters::new(&[]).life_cycle(), Ok(None));
}

// ---- BER-TLV, §5.2.2 ----

fn all(bytes: &[u8]) -> Vec<Result<Tlv<'_>, TlvError>> {
    tlv_objects(bytes).collect()
}

#[test]
fn tag_fields_of_one_two_and_three_bytes() {
    let one = all(&[0x82, 0x01, 0xAA]);
    assert_eq!(
        one,
        [Ok(Tlv {
            tag: 0x82,
            value: &[0xAA]
        })]
    );
    // 5F52 (historical bytes): two-byte tag, second byte 1F to 7F
    assert_eq!(
        all(&[0x5F, 0x52, 0x02, 0x01, 0x02]),
        [Ok(Tlv {
            tag: 0x5F52,
            value: &[1, 2]
        })]
    );
    assert_eq!(
        all(&[0x5F, 0x1F, 0x00]),
        [Ok(Tlv {
            tag: 0x5F1F,
            value: &[]
        })]
    );
    // three bytes: second 81 to FF, third 00 to 7F
    assert_eq!(
        all(&[0xDF, 0x81, 0x22, 0x01, 0x07]),
        [Ok(Tlv {
            tag: 0x00DF_8122,
            value: &[7]
        })]
    );
    assert_eq!(
        all(&[0xDF, 0xFF, 0x7F, 0x00]),
        [Ok(Tlv {
            tag: 0x00DF_FF7F,
            value: &[]
        })]
    );
}

#[test]
fn invalid_tag_bytes_are_refused() {
    // second byte 00 to 1E and 80 are invalid
    for second in [0x00, 0x01, 0x1E, 0x80] {
        assert_eq!(
            all(&[0x5F, second, 0x00]),
            [Err(TlvError::InvalidTagByte(second))],
            "{second:02X}"
        );
    }
    // a third byte with bit 8 set would make four bytes: reserved
    assert_eq!(all(&[0xDF, 0x81, 0x80, 0x00]), [Err(TlvError::TagTooLong)]);
    assert_eq!(all(&[0x5F]), [Err(TlvError::Truncated)]);
}

#[test]
fn the_constructed_bit_is_bit_6_of_the_first_tag_byte() {
    let tlv = |tag| Tlv { tag, value: &[] };
    assert!(tlv(0x62).is_constructed());
    assert!(!tlv(0x82).is_constructed());
    assert!(tlv(0x7F49).is_constructed()); // 7F: bit 6 set
    assert!(!tlv(0x5F52).is_constructed()); // 5F: bit 6 clear
    assert!(tlv(0x00FF_8122).is_constructed());
    assert!(!tlv(0x00DF_8122).is_constructed());
}

#[test]
fn length_fields_follow_table_8() {
    assert_eq!(all(&[0x80 + 1, 0x00]).len(), 1); // tag 81, length 00
    let mut v = vec![0x81, 0x81, 0x80];
    v.extend([0x11; 128]);
    assert_eq!(
        all(&v),
        [Ok(Tlv {
            tag: 0x81,
            value: &[0x11; 128]
        })]
    );
    let mut v = vec![0x81, 0x82, 0x01, 0x00];
    v.extend([0x22; 256]);
    assert_eq!(
        all(&v),
        [Ok(Tlv {
            tag: 0x81,
            value: &[0x22; 256]
        })]
    );
    // three and four length bytes, short values: zero-padded lengths are still lengths
    assert_eq!(
        all(&[0x81, 0x83, 0x00, 0x00, 0x01, 0x07]),
        [Ok(Tlv {
            tag: 0x81,
            value: &[7]
        })]
    );
    assert_eq!(
        all(&[0x81, 0x84, 0x00, 0x00, 0x00, 0x01, 0x07]),
        [Ok(Tlv {
            tag: 0x81,
            value: &[7]
        })]
    );
    // 80 (indefinite) and 85 to FF are invalid as the first byte
    for b in [0x80, 0x85, 0xFF] {
        assert_eq!(
            all(&[0x81, b, 0x00]),
            [Err(TlvError::InvalidLengthByte(b))],
            "{b:02X}"
        );
    }
    // a value shorter than its length, and a length field cut short
    assert_eq!(all(&[0x81, 0x03, 0x01]), [Err(TlvError::Truncated)]);
    assert_eq!(all(&[0x81, 0x82, 0x01]), [Err(TlvError::Truncated)]);
}

#[test]
fn zero_padding_is_skipped_between_objects_and_the_iterator_stops_at_an_error() {
    assert_eq!(
        all(&[0x00, 0x00, 0x82, 0x01, 0xAA, 0x00, 0x83, 0x00, 0x00]),
        [
            Ok(Tlv {
                tag: 0x82,
                value: &[0xAA]
            }),
            Ok(Tlv {
                tag: 0x83,
                value: &[]
            }),
        ]
    );
    let after_error = all(&[0x81, 0x80, 0x82, 0x00]);
    assert_eq!(after_error, [Err(TlvError::InvalidLengthByte(0x80))]);
}

// ---- §8.1.2, the initial data string ----

fn encoded(access: InitialAccess<'_>) -> Vec<u8> {
    let cmd = access.command().unwrap();
    let mut out = [0u8; 300];
    let n = cmd.encode_into(Form::Short, &mut out).unwrap();
    out[..n].to_vec()
}

#[test]
fn length_one_is_read_binary_with_the_byte_as_le() {
    let a = InitialAccess::from_value(&[0x20]).unwrap();
    assert_eq!(a, InitialAccess::ReadBinary { le: 0x20 });
    assert_eq!(encoded(a), [0x00, 0xB0, 0x00, 0x00, 0x20]);
    // Le 00 is 256 in a short Le field, which encodes back as 00
    let a = InitialAccess::from_value(&[0x00]).unwrap();
    assert_eq!(a.command().unwrap().le, Some(256));
    assert_eq!(encoded(a), [0x00, 0xB0, 0x00, 0x00, 0x00]);
}

#[test]
fn length_two_with_bit_8_set_is_read_binary_by_short_ef() {
    // Table 89: bit 8 = 1 transparent structure; bits 5 to 1 short EF identifier; P1 = the first byte, P2 = 00
    let a = InitialAccess::from_value(&[0x85, 0x10]).unwrap();
    assert_eq!(a, InitialAccess::ReadBinaryShortEf { sfi: 5, le: 0x10 });
    assert_eq!(encoded(a), [0x00, 0xB0, 0x85, 0x00, 0x10]);
    let a = InitialAccess::from_value(&[0x9F, 0x01]).unwrap();
    assert_eq!(encoded(a), [0x00, 0xB0, 0x9F, 0x00, 0x01]);
}

#[test]
fn length_two_with_bit_8_clear_is_read_record_by_short_ef() {
    // P1 = 01, P2 = identifier in bits 8 to 4 and 110 in bits 3 to 1: SFI 5 gives 0010 1110
    let a = InitialAccess::from_value(&[0x05, 0x00]).unwrap();
    assert_eq!(a, InitialAccess::ReadRecord { sfi: 5, le: 0 });
    assert_eq!(encoded(a), [0x00, 0xB2, 0x01, 0x2E, 0x00]);
    let a = InitialAccess::from_value(&[0x1F, 0x08]).unwrap();
    assert_eq!(encoded(a), [0x00, 0xB2, 0x01, 0xFE, 0x08]);
}

#[test]
fn reserved_first_bytes_and_undefined_lengths_are_refused() {
    // Table 89: bits 7 and 6 other than 00 are reserved
    for first in [0x20, 0x40, 0x60, 0xA0, 0xC0, 0xE0] {
        assert_eq!(
            InitialAccess::from_value(&[first, 0x01]),
            Err(InitialAccessError::ReservedBits(first)),
            "{first:02X}"
        );
    }
    for len in [0usize, 3, 4] {
        assert_eq!(
            InitialAccess::from_value(&vec![0x00; len]),
            Err(InitialAccessError::LengthNotDefined(len))
        );
    }
}

#[test]
fn five_bytes_or_more_are_the_command_apdu() {
    // constructed: SELECT by file identifier 3F00 with Le absent: 00 A4 00 0C 02 3F 00 (7 bytes)
    let value = [0x00, 0xA4, 0x00, 0x0C, 0x02, 0x3F, 0x00];
    let a = InitialAccess::from_value(&value).unwrap();
    assert_eq!(a, InitialAccess::Apdu(&value));
    let cmd = a.command().unwrap();
    assert_eq!((cmd.ins, cmd.data), (0xA4, &[0x3F, 0x00][..]));
    // exactly five bytes is still a command APDU
    let five = [0x00, 0xB0, 0x00, 0x00, 0x10];
    assert_eq!(
        InitialAccess::from_value(&five).unwrap(),
        InitialAccess::Apdu(&five)
    );
    // bytes that are not a command APDU
    assert!(
        InitialAccess::from_value(&[0x00, 0xA4, 0x00, 0x0C, 0x05, 0x01])
            .unwrap()
            .command()
            .is_err()
    );
}

// ---- EF.ATR, §8.1.1.1 and §8.2.1.1 ----

#[test]
fn ef_dir_and_ef_atr_are_under_the_mf() {
    assert_eq!(EF_DIR_PATH, [0x3F, 0x00, 0x2F, 0x00]);
    assert_eq!(EF_ATR_PATH, [0x3F, 0x00, 0x2F, 0x01]);
    assert_eq!(EF_DIR_SHORT_ID, 0b11110);
}

#[test]
fn a_4x_0y_object_is_the_compact_xy_object() {
    // tag 43 length 01 is the compact object 31 (card service data); tag 44 length 02 is 42 (initial access data)
    let t = Tlv {
        tag: 0x43,
        value: &[0xC0],
    };
    assert_eq!(
        t.to_compact(),
        Some(CompactObject {
            header: 0x31,
            value: &[0xC0]
        })
    );
    let t = Tlv {
        tag: 0x44,
        value: &[0x85, 0x10],
    };
    assert_eq!(
        t.to_compact(),
        Some(CompactObject {
            header: 0x42,
            value: &[0x85, 0x10]
        })
    );
    // 4F with a length of 0 to 15 is an application identifier, compact 'FY'
    let t = Tlv {
        tag: 0x4F,
        value: &[0xA0, 0x00],
    };
    assert_eq!(
        t.to_compact().map(|c| c.kind()),
        Some(ObjectKind::ApplicationIdentifier)
    );
    // not 4X, or longer than 0Y can say
    assert_eq!(
        Tlv {
            tag: 0x61,
            value: &[]
        }
        .to_compact(),
        None
    );
    assert_eq!(
        Tlv {
            tag: 0x5F52,
            value: &[]
        }
        .to_compact(),
        None
    );
    assert_eq!(
        Tlv {
            tag: 0x44,
            value: &[0; 16]
        }
        .to_compact(),
        None
    );
}

/// EF.ATR content, constructed: padding, card service data `C0`, initial access data `85 10`, card LCS `05`, an
/// application template `61` that is not a `4X` object, and an issuer data object `54`.
const EF_ATR: [u8; 22] = [
    0x00, 0x43, 0x01, 0xC0, 0x44, 0x02, 0x85, 0x10, 0x48, 0x01, 0x05, 0x61, 0x04, 0x4F, 0x02, 0xA0,
    0x00, 0x00, 0x54, 0x02, 0xAA, 0xBB,
];

#[test]
fn ef_atr_carries_the_historical_data_elements_as_4x_0y_objects() {
    let ef = EfAtr::new(&EF_ATR);
    assert_eq!(ef.card_service_data().map(|c| c.0), Some(0xC0));
    assert!(ef.card_service_data().unwrap().select_by_full_df_name());
    assert!(ef.card_service_data().unwrap().select_by_partial_df_name());
    assert_eq!(
        ef.initial_access(),
        Some(Ok(InitialAccess::ReadBinaryShortEf { sfi: 5, le: 0x10 }))
    );
    assert_eq!(ef.card_life_cycle(), Some(LifeCycle::OperationalActivated));
    assert_eq!(ef.objects().count(), 5);
}

#[test]
fn ef_atr_without_an_element_has_none_and_a_bad_initial_access_says_so() {
    let ef = EfAtr::new(&[0x61, 0x00]);
    assert_eq!(ef.card_service_data(), None);
    assert_eq!(ef.initial_access(), None);
    assert_eq!(ef.card_life_cycle(), None);
    // tag 43 must have one byte; tag 44 of length three is not defined
    assert_eq!(
        EfAtr::new(&[0x43, 0x02, 0x01, 0x02]).card_service_data(),
        None
    );
    assert_eq!(
        EfAtr::new(&[0x44, 0x03, 0x01, 0x02, 0x03]).initial_access(),
        Some(Err(InitialAccessError::LengthNotDefined(3)))
    );
    // tag 48 must have one byte
    assert_eq!(
        EfAtr::new(&[0x48, 0x02, 0x05, 0x05]).card_life_cycle(),
        None
    );
}

// ---- the same data elements in the historical bytes ----

#[test]
fn the_status_indicator_life_cycle_is_read_by_table_13() {
    // constructed: category 00, no objects, status indicator LCS 03 (initialisation), SW 9000
    let h = Historical::parse(&[0x00, 0x03, 0x90, 0x00]).unwrap();
    assert_eq!(
        h.status_indicator().unwrap().life_cycle(),
        Some(LifeCycle::Initialisation)
    );
    // category 80, status indicator object 82 (SW1-SW2 only): no LCS
    let h = Historical::parse(&[0x80, 0x82, 0x90, 0x00]).unwrap();
    assert_eq!(h.status_indicator().unwrap().life_cycle(), None);
    let h = Historical::parse(&[0x80, 0x81, 0x0D]).unwrap();
    assert_eq!(
        h.status_indicator().unwrap().life_cycle(),
        Some(LifeCycle::Termination)
    );
}

#[test]
fn a_country_indicator_is_three_decimal_quartets_and_national_data() {
    // constructed: header 13, country code 840 (digits 8 4 0), one national quartet 5, then AB
    let obj = CompactObject {
        header: 0x13,
        value: &[0x84, 0x05, 0xAB],
    };
    let c = obj.country_indicator().unwrap();
    assert_eq!(
        (c.code, c.first_national_quartet, c.rest),
        (840, 5, &[0xAB][..])
    );
    // the smallest: code 001 and one national quartet
    let obj = CompactObject {
        header: 0x12,
        value: &[0x00, 0x10],
    };
    assert_eq!(obj.country_indicator().unwrap().code, 1);
    // a non-decimal quartet in the code, a single byte, and an issuer object
    assert_eq!(
        CompactObject {
            header: 0x12,
            value: &[0x0A, 0x10]
        }
        .country_indicator(),
        None
    );
    assert_eq!(
        CompactObject {
            header: 0x12,
            value: &[0x08, 0xA0]
        }
        .country_indicator(),
        None
    );
    assert_eq!(
        CompactObject {
            header: 0x11,
            value: &[0x08]
        }
        .country_indicator(),
        None
    );
    assert_eq!(
        CompactObject {
            header: 0x22,
            value: &[0x08, 0x40]
        }
        .country_indicator(),
        None
    );
}

/// §8.1.1.1 and §8.1.1.2.7: the card capabilities in EF.ATR are a tag `47` object of one to three bytes.
#[test]
fn ef_atr_states_the_software_function_tables() {
    let content = [0x43, 0x01, 0xB8, 0x47, 0x03, 0x80, 0x01, 0xD4];
    let ef = EfAtr::new(&content);
    let tables = ef.capability_tables().unwrap();
    assert_eq!(tables.selection_methods.0, 0x80);
    assert_eq!(tables.data_coding.map(|d| d.0), Some(0x01));
    assert_eq!(ef.card_capabilities().map(|c| c.third_table), Some(0xD4));
    // One or two tables state no third table.
    for short in [&[0x47, 0x01, 0x80][..], &[0x47, 0x02, 0x80, 0x01][..]] {
        let ef = EfAtr::new(short);
        assert!(ef.capability_tables().is_some());
        assert_eq!(ef.card_capabilities(), None);
    }
    // No such object, and a length the header does not allow.
    assert_eq!(EfAtr::new(&[0x43, 0x01, 0xB8]).capability_tables(), None);
    assert_eq!(
        EfAtr::new(&[0x47, 0x04, 1, 2, 3, 4]).capability_tables(),
        None
    );
}
