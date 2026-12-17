//! Encoders and the configuration builder, through the public API only.
//! Every expected byte string is a constructed vector from `common` (design §6), compared
//! with what the encoders write, and every encoder is also read back through the parser with
//! values that differ from field to field.

mod common;

use common::{
    blob, ccid_pinpad, ccid_short_apdu, cfg, dev, ep_bulk_in, ep_bulk_out, ep_int, hex, iad,
    if_ccid, osc, qual,
};
use usb_descriptors::{
    AssociationFields, BuildError, CcidDescriptor, CcidFields, Configuration, ConfigurationBuilder,
    ConfigurationFields, DeviceDescriptor, DeviceFields, DeviceQualifier, Encode,
    EndpointDescriptor, EndpointFields, Error, InterfaceAssociation, InterfaceDescriptor,
    InterfaceFields, MAX_STRING_UNITS, QualifierFields, StringDescriptor, encode_lang_ids,
    encode_string,
};

fn encoded<E: Encode>(e: &E) -> Vec<u8> {
    let mut out = vec![0xEE; E::LEN + 3];
    let n = e.encode_into(&mut out).unwrap();
    assert_eq!(n, E::LEN);
    // The three spare bytes are untouched.
    assert_eq!(out[E::LEN..], [0xEE, 0xEE, 0xEE]);
    out.truncate(n);
    out
}

fn interface_ccid_fields() -> InterfaceFields {
    InterfaceFields {
        number: 0,
        alternate_setting: 0,
        num_endpoints: 3,
        class: 0x0B,
        sub_class: 0,
        protocol: 0,
        index: 4,
    }
}

fn short_apdu_fields() -> CcidFields {
    CcidFields {
        bcd_ccid: 0x0110,
        max_slot_index: 0,
        voltage_support: 7,
        protocols: 3,
        default_clock_khz: 0x0DFC,
        maximum_clock_khz: 0x37F0,
        num_clocks_supported: 0,
        data_rate_bps: 0x2580,
        max_data_rate_bps: 0x0001_C200,
        num_data_rates_supported: 0,
        max_ifsd: 0xFE,
        synch_protocols: 0,
        mechanical: 0,
        features: 0x0012_00BE,
        max_message_length: 0x010F,
        class_get_response: 0xFF,
        class_envelope: 0xFF,
        lcd_layout: 0,
        pin_support: 0,
        max_busy_slots: 1,
    }
}

fn ep_fields(address: u8, attributes: u8, size: u16, interval: u8) -> EndpointFields {
    EndpointFields {
        address,
        attributes,
        max_packet_size: size,
        interval,
    }
}

#[test]
fn each_encoder_writes_the_constructed_vector_of_its_table() {
    let device = DeviceFields {
        bcd_usb: 0x0200,
        device_class: 0,
        device_sub_class: 0,
        device_protocol: 0,
        max_packet_size0: 8,
        vendor_id: 0x1234,
        product_id: 0xABCD,
        bcd_device: 0x0100,
        manufacturer_index: 1,
        product_index: 2,
        serial_index: 3,
        num_configurations: 1,
    };
    assert_eq!(encoded(&device), dev());

    let qualifier = QualifierFields {
        bcd_usb: 0x0200,
        max_packet_size0: 0x40,
        num_configurations: 1,
        ..QualifierFields::default()
    };
    assert_eq!(encoded(&qualifier), qual());

    let header = ConfigurationFields {
        other_speed: false,
        total_length: 0x5D,
        num_interfaces: 1,
        configuration_value: 1,
        configuration_index: 0,
        attributes: 0xA0,
        max_power: 0x32,
    };
    assert_eq!(encoded(&header), cfg());
    let other = ConfigurationFields {
        other_speed: true,
        total_length: 0x19,
        attributes: 0x80,
        ..header
    };
    assert_eq!(encoded(&other), osc());

    assert_eq!(encoded(&interface_ccid_fields()), if_ccid());

    let assoc = AssociationFields {
        first_interface: 0,
        interface_count: 1,
        function_class: 0x0B,
        function_sub_class: 0,
        function_protocol: 0,
        function_index: 5,
    };
    assert_eq!(encoded(&assoc), iad());

    assert_eq!(encoded(&ep_fields(0x01, 0x02, 64, 0)), ep_bulk_out());
    assert_eq!(encoded(&ep_fields(0x82, 0x02, 64, 0)), ep_bulk_in());
    assert_eq!(encoded(&ep_fields(0x83, 0x03, 8, 255)), ep_int());

    assert_eq!(encoded(&short_apdu_fields()), ccid_short_apdu());
    let pinpad = CcidFields {
        max_slot_index: 1,
        voltage_support: 3,
        features: 0x0001_008E,
        lcd_layout: 0x0210,
        pin_support: 3,
        max_busy_slots: 2,
        ..short_apdu_fields()
    };
    assert_eq!(encoded(&pinpad), ccid_pinpad());
}

#[test]
fn encoded_device_fields_read_back_each_at_its_own_offset() {
    // constructed: every field of the descriptors gets a value no other field has.
    let device = DeviceFields {
        bcd_usb: 0x0310,
        device_class: 0x11,
        device_sub_class: 0x12,
        device_protocol: 0x13,
        max_packet_size0: 0x14,
        vendor_id: 0x1516,
        product_id: 0x1718,
        bcd_device: 0x191A,
        manufacturer_index: 0x1B,
        product_index: 0x1C,
        serial_index: 0x1D,
        num_configurations: 0x1E,
    };
    let bytes = encoded(&device);
    let view = DeviceDescriptor::from_bytes(&bytes).unwrap();
    assert_eq!(
        (view.bcd_usb(), view.device_class(), view.device_sub_class()),
        (0x0310, 0x11, 0x12)
    );
    assert_eq!(
        (view.device_protocol(), view.max_packet_size0()),
        (0x13, 0x14)
    );
    assert_eq!(
        (view.vendor_id(), view.product_id(), view.bcd_device()),
        (0x1516, 0x1718, 0x191A)
    );
    assert_eq!(
        (
            view.manufacturer_index(),
            view.product_index(),
            view.serial_index(),
            view.num_configurations()
        ),
        (0x1B, 0x1C, 0x1D, 0x1E)
    );

    let qualifier = QualifierFields {
        bcd_usb: 0x0201,
        device_class: 0x21,
        device_sub_class: 0x22,
        device_protocol: 0x23,
        max_packet_size0: 0x24,
        num_configurations: 0x25,
    };
    let bytes = encoded(&qualifier);
    let view = DeviceQualifier::from_bytes(&bytes).unwrap();
    assert_eq!(
        (view.bcd_usb(), view.device_class(), view.device_sub_class()),
        (0x0201, 0x21, 0x22)
    );
    assert_eq!(
        (
            view.device_protocol(),
            view.max_packet_size0(),
            view.num_configurations()
        ),
        (0x23, 0x24, 0x25)
    );
    assert_eq!(view.reserved(), 0);
}

#[test]
fn encoded_interface_association_and_endpoint_fields_read_back_each_at_its_own_offset() {
    let interface = InterfaceFields {
        number: 0x31,
        alternate_setting: 0x32,
        num_endpoints: 0x33,
        class: 0x34,
        sub_class: 0x35,
        protocol: 0x36,
        index: 0x37,
    };
    let bytes = encoded(&interface);
    let view = InterfaceDescriptor::from_bytes(&bytes).unwrap();
    assert_eq!(
        (
            view.number(),
            view.alternate_setting(),
            view.num_endpoints()
        ),
        (0x31, 0x32, 0x33)
    );
    assert_eq!(
        (
            view.class(),
            view.sub_class(),
            view.protocol(),
            view.index()
        ),
        (0x34, 0x35, 0x36, 0x37)
    );

    let association = AssociationFields {
        first_interface: 0x41,
        interface_count: 0x42,
        function_class: 0x43,
        function_sub_class: 0x44,
        function_protocol: 0x45,
        function_index: 0x46,
    };
    let bytes = encoded(&association);
    let view = InterfaceAssociation::from_bytes(&bytes).unwrap();
    assert_eq!(
        (
            view.first_interface(),
            view.interface_count(),
            view.function_class()
        ),
        (0x41, 0x42, 0x43)
    );
    assert_eq!(
        (
            view.function_sub_class(),
            view.function_protocol(),
            view.function_index()
        ),
        (0x44, 0x45, 0x46)
    );

    let bytes = encoded(&ep_fields(0x85, 0x05, 0x1234, 0x56));
    let view = EndpointDescriptor::from_bytes(&bytes).unwrap();
    assert_eq!((view.address(), view.attributes()), (0x85, 0x05));
    assert_eq!(
        (view.raw_max_packet_size(), view.interval()),
        (0x1234, 0x56)
    );
}

#[test]
fn encoded_class_descriptor_reads_back_each_field_at_its_own_offset() {
    // constructed: a distinct value in every field, wide ones with four different bytes.
    let f = CcidFields {
        bcd_ccid: 0x5152,
        max_slot_index: 0x53,
        voltage_support: 0x54,
        protocols: 0x5556_5758,
        default_clock_khz: 0x595A_5B5C,
        maximum_clock_khz: 0x5D5E_5F60,
        num_clocks_supported: 0x61,
        data_rate_bps: 0x6263_6465,
        max_data_rate_bps: 0x6667_6869,
        num_data_rates_supported: 0x6A,
        max_ifsd: 0x6B6C_6D6E,
        synch_protocols: 0x6F70_7172,
        mechanical: 0x7374_7576,
        features: 0x7778_797A,
        max_message_length: 0x7B7C_7D7E,
        class_get_response: 0x7F,
        class_envelope: 0x80,
        lcd_layout: 0x8182,
        pin_support: 0x83,
        max_busy_slots: 0x84,
    };
    let b = encoded(&f);
    let d = CcidDescriptor::from_bytes(&b).unwrap();
    assert_eq!((d.bcd_ccid(), d.max_slot_index()), (0x5152, 0x53));
    assert_eq!(d.voltage_support().0, 0x54);
    assert_eq!(d.protocols().0, 0x5556_5758);
    assert_eq!(
        (d.default_clock_khz(), d.maximum_clock_khz()),
        (0x595A_5B5C, 0x5D5E_5F60)
    );
    assert_eq!(d.num_clocks_supported(), 0x61);
    assert_eq!(
        (d.data_rate_bps(), d.max_data_rate_bps()),
        (0x6263_6465, 0x6667_6869)
    );
    assert_eq!(d.num_data_rates_supported(), 0x6A);
    assert_eq!(d.max_ifsd(), 0x6B6C_6D6E);
    assert_eq!(d.synch_protocols().0, 0x6F70_7172);
    assert_eq!(d.mechanical().0, 0x7374_7576);
    assert_eq!(d.features().bits(), 0x7778_797A);
    assert_eq!(d.max_message_length(), 0x7B7C_7D7E);
    assert_eq!((d.class_get_response(), d.class_envelope()), (0x7F, 0x80));
    let lcd = d.lcd_layout().unwrap();
    assert_eq!((lcd.lines, lcd.chars_per_line), (0x81, 0x82));
    assert_eq!(d.pin_support().0, 0x83);
    assert_eq!(d.max_busy_slots(), 0x84);
}

#[test]
fn an_encoder_refuses_a_short_buffer_and_writes_nothing() {
    let mut out = [0xEE; 53];
    assert_eq!(
        short_apdu_fields().encode_into(&mut out),
        Err(Error::Build(BuildError::BufferTooSmall {
            needed: 54,
            available: 53
        }))
    );
    assert!(out.iter().all(|b| *b == 0xEE));
    let mut out = [0xEE; 6];
    assert_eq!(
        ep_fields(1, 2, 3, 4).encode_into(&mut out),
        Err(Error::Build(BuildError::BufferTooSmall {
            needed: 7,
            available: 6
        }))
    );
    assert!(out.iter().all(|b| *b == 0xEE));
    // Exactly enough is enough.
    let mut out = [0u8; 7];
    assert_eq!(ep_fields(1, 2, 3, 4).encode_into(&mut out), Ok(7));
}

#[test]
fn the_builder_assembles_the_design_blob_and_fills_wtotallength() {
    let mut out = [0u8; 200];
    let mut b = ConfigurationBuilder::new(
        &mut out,
        &ConfigurationFields {
            // Deliberately wrong: the builder must replace it.
            total_length: 0xFFFF,
            num_interfaces: 1,
            configuration_value: 1,
            attributes: 0xA0,
            max_power: 0x32,
            ..ConfigurationFields::default()
        },
    )
    .unwrap();
    b.push(&interface_ccid_fields())
        .unwrap()
        .push(&short_apdu_fields())
        .unwrap()
        .push(&ep_fields(0x01, 0x02, 64, 0))
        .unwrap()
        .push(&ep_fields(0x82, 0x02, 64, 0))
        .unwrap()
        .push(&ep_fields(0x83, 0x03, 8, 255))
        .unwrap();
    assert_eq!(b.written(), 93);
    let built = b.finish();
    assert_eq!(built, blob().as_slice());
    let c = Configuration::parse(built).unwrap();
    assert_eq!(c.header().total_length(), 93);
    assert_eq!(c.trailing(), []);
}

#[test]
fn a_built_configuration_with_an_association_parses_and_groups() {
    let mut out = [0u8; 100];
    let mut b = ConfigurationBuilder::new(&mut out, &ConfigurationFields::default()).unwrap();
    b.push(&AssociationFields {
        first_interface: 0,
        interface_count: 2,
        function_class: 0xFF,
        ..AssociationFields::default()
    })
    .unwrap()
    .push_raw(&hex("04 24 AA BB"))
    .unwrap();
    for n in 0..2 {
        b.push(&InterfaceFields {
            number: n,
            class: 0xFF,
            ..InterfaceFields::default()
        })
        .unwrap();
    }
    let built = b.finish();
    let c = Configuration::parse(built).unwrap();
    assert_eq!(c.association_issues().count(), 0);
    let covered: Vec<_> = c
        .interfaces()
        .map(|v| v.unwrap().association.is_some())
        .collect();
    assert_eq!(covered, [true, true]);
    // The raw vendor descriptor went in byte for byte, ahead of the interfaces.
    let globals: Vec<_> = c
        .raw_descriptors()
        .map(|r| r.unwrap().bytes.len())
        .collect();
    assert_eq!(globals, [9, 8, 4, 9, 9]);
}

#[test]
fn the_builder_refuses_what_does_not_fit_and_appends_nothing() {
    let mut out = [0u8; 20];
    let mut b = ConfigurationBuilder::new(&mut out, &ConfigurationFields::default()).unwrap();
    b.push(&interface_ccid_fields()).unwrap();
    assert_eq!(b.written(), 18);
    assert_eq!(
        b.push(&ep_fields(1, 2, 3, 4)).unwrap_err(),
        Error::Build(BuildError::BufferTooSmall {
            needed: 25,
            available: 20
        })
    );
    assert_eq!(
        b.push_raw(&[3, 0x24, 0]).unwrap_err(),
        Error::Build(BuildError::BufferTooSmall {
            needed: 21,
            available: 20
        })
    );
    assert_eq!(b.written(), 18);
    let built = b.finish();
    assert_eq!(built.len(), 18);
    assert_eq!(u16::from_le_bytes([built[2], built[3]]), 18);

    let mut tiny = [0u8; 8];
    assert_eq!(
        ConfigurationBuilder::new(&mut tiny, &ConfigurationFields::default()).unwrap_err(),
        Error::Build(BuildError::BufferTooSmall {
            needed: 9,
            available: 8
        })
    );
}

#[test]
fn a_raw_descriptor_must_carry_its_own_length() {
    let mut out = [0u8; 40];
    let mut b = ConfigurationBuilder::new(&mut out, &ConfigurationFields::default()).unwrap();
    for bad in [
        &[][..],
        &[1][..],
        &[2][..],
        &[1, 0x24][..],
        &[5, 0x24, 0][..],
        &[2, 0x24, 0][..],
    ] {
        assert_eq!(
            b.push_raw(bad).unwrap_err(),
            Error::Build(BuildError::RawNotFramed {
                b_length: bad.first().copied().unwrap_or(0),
                len: bad.len()
            }),
            "{bad:?}"
        );
    }
    assert_eq!(b.written(), 9);
    // Two bytes is the smallest framed descriptor: length and type.
    b.push_raw(&[2, 0x24]).unwrap();
    assert_eq!(b.written(), 11);
}

/// constructed: a framed descriptor of `len` bytes, type 0x24, zero payload.
fn framed(len: u8) -> Vec<u8> {
    let mut v = vec![0u8; usize::from(len)];
    v[0] = len;
    v[1] = 0x24;
    v
}

#[test]
fn a_total_that_does_not_fit_wtotallength_is_refused() {
    let mut out = vec![0u8; 70_000];
    let mut b = ConfigurationBuilder::new(&mut out, &ConfigurationFields::default()).unwrap();
    for _ in 0..256 {
        b.push_raw(&framed(255)).unwrap();
    }
    // 9 + 256 * 255 = 65_289; one more 255-byte descriptor would make 65_544 > 65_535.
    assert_eq!(b.written(), 65_289);
    assert_eq!(
        b.push_raw(&framed(255)).unwrap_err(),
        Error::Build(BuildError::TotalLengthOverflow { total: 65_544 })
    );
    assert_eq!(b.written(), 65_289);
    // A descriptor that makes exactly u16::MAX is accepted.
    b.push_raw(&framed(246)).unwrap();
    assert_eq!(b.written(), 65_535);
    assert_eq!(
        b.push(&ep_fields(1, 2, 3, 4)).unwrap_err(),
        Error::Build(BuildError::TotalLengthOverflow { total: 65_542 })
    );
    let built = b.finish();
    assert_eq!(u16::from_le_bytes([built[2], built[3]]), 65_535);
    assert_eq!(
        Configuration::parse(built)
            .unwrap()
            .raw_descriptors()
            .count(),
        258
    );
}

// ---- string descriptors (USB 2.0 §9.6.7) ----------------------------------------------------

fn string_bytes(text: &str) -> Vec<u8> {
    let mut out = vec![0xEE; 300];
    let n = encode_string(text, &mut out).unwrap();
    out.truncate(n);
    out
}

#[test]
fn a_string_is_written_as_length_type_three_and_little_endian_units_without_a_terminator() {
    // constructed: "Card" is C=0043 a=0061 r=0072 d=0064, each unit low byte first.
    assert_eq!(string_bytes("Card"), hex("0A 03 43 00 61 00 72 00 64 00"));
    // constructed: U+00E9 and U+20AC are one unit each, low byte first.
    assert_eq!(string_bytes("\u{e9}\u{20ac}"), hex("06 03 E9 00 AC 20"));
    // constructed: U+1F4B3 is the surrogate pair D83D DCB3, so two units.
    assert_eq!(string_bytes("\u{1F4B3}"), hex("06 03 3D D8 B3 DC"));
    // The empty string is the two-byte header alone.
    assert_eq!(string_bytes(""), hex("02 03"));
}

#[test]
fn an_encoded_string_reads_back_through_the_parser() {
    let text = "Reader \u{e9}\u{20ac}\u{1F4B3}";
    let bytes = string_bytes(text);
    let parsed = StringDescriptor::from_bytes(&bytes).unwrap();
    assert_eq!(parsed.chars().collect::<String>(), text);
    assert_eq!(parsed.payload().len(), bytes.len() - 2);
}

#[test]
fn string_descriptor_zero_is_a_langid_array_written_low_byte_first() {
    let mut out = [0xEE; 12];
    // constructed: 0409 (English, United States) and 0407 (German, Standard).
    let n = encode_lang_ids(&[0x0409, 0x0407], &mut out).unwrap();
    assert_eq!(out[..n], hex("06 03 09 04 07 04")[..]);
    assert_eq!(out[n..], [0xEE; 6]);
    let parsed = StringDescriptor::from_bytes(&out[..n]).unwrap();
    assert_eq!(parsed.lang_ids().collect::<Vec<_>>(), [0x0409, 0x0407]);
    assert_eq!(encode_lang_ids(&[], &mut out).unwrap(), 2);
    assert_eq!(out[..2], [2, 3]);
}

#[test]
fn a_string_of_126_units_fits_and_127_does_not() {
    assert_eq!(MAX_STRING_UNITS, 126);
    let longest = "a".repeat(126);
    let bytes = string_bytes(&longest);
    assert_eq!(bytes.len(), 254);
    assert_eq!(bytes[0], 254);
    let mut out = [0xEE; 300];
    let too_long = "a".repeat(127);
    assert_eq!(
        encode_string(&too_long, &mut out).unwrap_err(),
        Error::Build(BuildError::StringTooLong { units: 127 })
    );
    assert!(out.iter().all(|&b| b == 0xEE), "nothing is written");
}

#[test]
fn the_limit_counts_units_not_characters() {
    // 63 characters outside the BMP are 126 units; 64 are 128.
    let fits = "\u{1F4B3}".repeat(63);
    assert_eq!(string_bytes(&fits).len(), 254);
    let mut out = [0u8; 300];
    assert_eq!(
        encode_string(&"\u{1F4B3}".repeat(64), &mut out).unwrap_err(),
        Error::Build(BuildError::StringTooLong { units: 128 })
    );
}

#[test]
fn a_langid_list_is_limited_like_a_string() {
    let mut out = [0u8; 300];
    assert_eq!(encode_lang_ids(&[0x0409; 126], &mut out).unwrap(), 254);
    assert_eq!(
        encode_lang_ids(&[0x0409; 127], &mut out).unwrap_err(),
        Error::Build(BuildError::StringTooLong { units: 127 })
    );
}

#[test]
fn a_string_refuses_a_short_buffer_and_writes_nothing() {
    let mut out = [0xEE; 9];
    assert_eq!(
        encode_string("Card", &mut out).unwrap_err(),
        Error::Build(BuildError::BufferTooSmall {
            needed: 10,
            available: 9
        })
    );
    assert_eq!(out, [0xEE; 9]);
    assert_eq!(
        encode_lang_ids(&[0x0409], &mut out[..3]).unwrap_err(),
        Error::Build(BuildError::BufferTooSmall {
            needed: 4,
            available: 3
        })
    );
    assert_eq!(out, [0xEE; 9]);
    // Exactly enough is enough.
    let mut exact = [0xEE; 10];
    assert_eq!(encode_string("Card", &mut exact).unwrap(), 10);
}
