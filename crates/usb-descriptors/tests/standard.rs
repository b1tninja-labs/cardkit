//! Standard descriptors and the configuration walker, through the public API only.
//! All vectors are constructed (see `common`).

mod common;

use common::{
    assemble, blob, ccid_short_apdu, cfg, dev, ep_bulk_in, ep_bulk_out, ep_int, hex, iad, if_ccid,
    osc, qual, set_total, str_abc, str0,
};
use usb_descriptors::{
    CcidDescriptor, Configuration, ConfigurationHeader, Descriptor, DescriptorType,
    DeviceDescriptor, DeviceQualifier, Direction, EndpointDescriptor, Error, InterfaceAssociation,
    InterfaceDescriptor, Issue, Kind, RawDescriptors, StringDescriptor, TotalLengthProblem,
    TransferType, classify,
};

// ---- one vector per descriptor ---------------------------------------------------------------

#[test]
fn device_fields_are_read_at_the_right_offsets_little_endian() {
    let b = dev();
    let d = DeviceDescriptor::from_bytes(&b).unwrap();
    assert_eq!(d.bcd_usb(), 0x0200);
    assert_eq!(d.max_packet_size0(), 8);
    assert_eq!(d.vendor_id(), 0x1234);
    assert_eq!(d.product_id(), 0xABCD);
    assert_eq!(d.bcd_device(), 0x0100);
    assert_eq!(
        (d.manufacturer_index(), d.product_index(), d.serial_index()),
        (1, 2, 3)
    );
    assert_eq!(d.num_configurations(), 1);
    assert_eq!(d.issues().count(), 0);
}

#[test]
fn device_issues_report_soft_problems_without_refusing_to_parse() {
    let mut b = dev();
    b[7] = 9; // bMaxPacketSize0
    b[5] = 3; // bDeviceSubClass while the class is 0
    let d = DeviceDescriptor::from_bytes(&b).unwrap();
    let issues: Vec<_> = d.issues().collect();
    assert_eq!(
        issues,
        [
            Issue::MaxPacketSize0 { value: 9 },
            Issue::SubClassWithoutClass { sub_class: 3 }
        ]
    );
}

#[test]
fn device_issues_stay_quiet_for_legal_values() {
    let mut b = dev();
    b[7] = 64; // bMaxPacketSize0 = 64 is legal
    b[4] = 0xFF; // vendor class: a sub-class is then allowed
    b[5] = 3;
    assert_eq!(
        DeviceDescriptor::from_bytes(&b).unwrap().issues().count(),
        0
    );
}

#[test]
fn qualifier_distinguishes_packet_size_from_configuration_count() {
    let b = qual();
    let q = DeviceQualifier::from_bytes(&b).unwrap();
    assert_eq!(q.bcd_usb(), 0x0200);
    assert_eq!(q.max_packet_size0(), 0x40);
    assert_eq!(q.num_configurations(), 1);
    assert_eq!(q.reserved(), 0);
    assert_eq!(q.issues().count(), 0);
}

#[test]
fn configuration_header_reads_length_attributes_and_power() {
    let b = cfg();
    let h = ConfigurationHeader::from_bytes(&b).unwrap();
    assert!(!h.is_other_speed());
    assert_eq!(h.total_length(), 0x005D);
    assert_eq!(h.num_interfaces(), 1);
    assert_eq!(h.configuration_value(), 1);
    assert_eq!(h.configuration_index(), 0);
    let a = h.attributes();
    assert!(a.reserved_bit7_set() && a.remote_wakeup() && !a.self_powered());
    assert_eq!(h.max_power_ma(), 100); // 0x32 units of 2 mA
    assert_eq!(h.issues().count(), 0);
}

#[test]
fn configuration_issue_when_bit_7_is_clear() {
    let mut b = cfg();
    b[7] = 0x20; // D7 clear, remote wakeup set
    let h = ConfigurationHeader::from_bytes(&b).unwrap();
    assert_eq!(
        h.issues().collect::<Vec<_>>(),
        [Issue::ConfigurationBit7Clear]
    );
    assert!(h.attributes().remote_wakeup());
}

#[test]
fn other_speed_configuration_uses_the_same_parser() {
    let o = osc();
    let h = ConfigurationHeader::from_bytes(&o).unwrap();
    assert!(h.is_other_speed());
    assert_eq!(h.total_length(), 25);
    assert!(!h.attributes().remote_wakeup());
    // A walkable other-speed configuration: 9 + 9 + 7 = 25.
    let mut v = osc();
    v.extend(if_ccid());
    v.extend(ep_bulk_out());
    let c = Configuration::parse(&v).unwrap();
    assert_eq!(c.raw_descriptors().count(), 3);
    assert!(c.header().is_other_speed());
}

#[test]
fn interface_fields() {
    let b = if_ccid();
    let i = InterfaceDescriptor::from_bytes(&b).unwrap();
    assert_eq!(
        (i.number(), i.alternate_setting(), i.num_endpoints()),
        (0, 0, 3)
    );
    assert_eq!(
        (i.class(), i.sub_class(), i.protocol(), i.index()),
        (0x0B, 0, 0, 4)
    );
}

#[test]
fn interface_association_fields_and_range() {
    let b = iad();
    let a = InterfaceAssociation::from_bytes(&b).unwrap();
    assert_eq!((a.first_interface(), a.interface_count()), (0, 1));
    assert_eq!(
        (
            a.function_class(),
            a.function_sub_class(),
            a.function_protocol(),
            a.function_index()
        ),
        (0x0B, 0, 0, 5)
    );
    assert!(a.covers(0) && !a.covers(1));
    assert_eq!(a.as_bytes().len(), 8);
}

#[test]
fn endpoint_fields_for_the_three_ccid_endpoints() {
    let (o, i, n) = (ep_bulk_out(), ep_bulk_in(), ep_int());
    let o = EndpointDescriptor::from_bytes(&o).unwrap();
    let i = EndpointDescriptor::from_bytes(&i).unwrap();
    let n = EndpointDescriptor::from_bytes(&n).unwrap();
    assert_eq!(
        (o.number(), o.direction(), o.transfer_type()),
        (1, Direction::Out, TransferType::Bulk)
    );
    assert_eq!(
        (i.number(), i.direction(), i.transfer_type()),
        (2, Direction::In, TransferType::Bulk)
    );
    assert_eq!(
        (n.number(), n.direction(), n.transfer_type()),
        (3, Direction::In, TransferType::Interrupt)
    );
    assert_eq!((o.max_packet_size(), n.max_packet_size()), (64, 8));
    assert_eq!((o.interval(), n.interval()), (0, 255));
    assert!(o.reserved_bits_clean() && i.reserved_bits_clean() && n.reserved_bits_clean());
}

#[test]
fn endpoint_decodes_additional_transactions_and_flags_reserved_bits() {
    // constructed: wMaxPacketSize 0x1400 is 1024 bytes with bits 12..11 = 10 (two more per microframe).
    let hs = hex("07 05 81 03 00 14 04");
    let e = EndpointDescriptor::from_bytes(&hs).unwrap();
    assert_eq!(e.max_packet_size(), 0x0400);
    assert_eq!(e.additional_transactions(), 2);
    assert!(e.reserved_bits_clean());
    // constructed: reserved address bit 4 set.
    let bad = hex("07 05 91 02 40 00 00");
    assert!(
        !EndpointDescriptor::from_bytes(&bad)
            .unwrap()
            .reserved_bits_clean()
    );
}

#[test]
fn string_descriptor_zero_is_a_langid_array() {
    let b = str0();
    let s = StringDescriptor::from_bytes(&b).unwrap();
    assert_eq!(s.lang_ids().collect::<Vec<_>>(), [0x0409]);
}

#[test]
fn string_descriptor_decodes_utf16le_without_terminator() {
    let b = str_abc();
    let s = StringDescriptor::from_bytes(&b).unwrap();
    assert_eq!(s.payload().len(), 6);
    assert_eq!(s.chars().collect::<String>(), "ABC");
    // constructed: an unpaired high surrogate becomes U+FFFD and never panics.
    let lone = hex("04 03 00 D8");
    let s = StringDescriptor::from_bytes(&lone).unwrap();
    assert_eq!(s.chars().collect::<String>(), "\u{FFFD}");
}

// ---- the 93-byte blob -------------------------------------------------------------------------

#[test]
fn blob_walks_as_six_raw_descriptors_summing_to_w_total_length() {
    let b = blob();
    assert_eq!(b.len(), 93);
    let c = Configuration::parse(&b).unwrap();
    let raws: Vec<_> = c.raw_descriptors().map(Result::unwrap).collect();
    let offsets: Vec<_> = raws.iter().map(|r| r.offset).collect();
    let lens: Vec<_> = raws.iter().map(|r| r.bytes.len()).collect();
    assert_eq!(offsets, [0, 9, 18, 72, 79, 86]);
    assert_eq!(lens, [9, 9, 54, 7, 7, 7]);
    assert_eq!(
        lens.iter().sum::<usize>(),
        usize::from(c.header().total_length())
    );
    assert_eq!(c.trailing(), [] as [u8; 0]);
}

#[test]
fn blob_typed_walk_yields_interface_ccid_and_three_endpoints() {
    let b = blob();
    let c = Configuration::parse(&b).unwrap();
    let d: Vec<_> = c.descriptors().map(Result::unwrap).collect();
    assert_eq!(d.len(), 5);
    assert!(matches!(d[0], Descriptor::Interface(_)));
    assert!(matches!(d[1], Descriptor::SmartCard(_)));
    assert!(d[2..].iter().all(|x| matches!(x, Descriptor::Endpoint(_))));
}

#[test]
fn blob_groups_into_one_interface_view() {
    let b = blob();
    let c = Configuration::parse(&b).unwrap();
    let views: Vec<_> = c.interfaces().map(Result::unwrap).collect();
    assert_eq!(views.len(), 1);
    let v = &views[0];
    assert!(v.association.is_none());
    assert!(v.smart_card().unwrap().is_ok());
    let eps: Vec<_> = v.endpoints().map(Result::unwrap).collect();
    let shape: Vec<_> = eps
        .iter()
        .map(|e| (e.direction(), e.transfer_type(), e.number()))
        .collect();
    assert_eq!(
        shape,
        [
            (Direction::Out, TransferType::Bulk, 1),
            (Direction::In, TransferType::Bulk, 2),
            (Direction::In, TransferType::Interrupt, 3)
        ]
    );
    assert_eq!(v.class_specific().count(), 1);
    assert_eq!(v.issues().count(), 0);
}

#[test]
fn descriptor_between_header_and_first_interface_is_walked_but_not_grouped() {
    // constructed: a vendor descriptor (type 0x24) that extends the configuration.
    let b = assemble(&[&hex("04 24 AA BB"), &if_ccid()]);
    let c = Configuration::parse(&b).unwrap();
    let d: Vec<_> = c.descriptors().map(Result::unwrap).collect();
    assert!(matches!(d[0], Descriptor::Other(r) if r.descriptor_type == DescriptorType(0x24)));
    assert_eq!(c.interfaces().count(), 1);
}

#[test]
fn alternate_settings_each_get_a_view_with_their_own_endpoints() {
    // constructed: interface 0 alt 0 (1 endpoint), alt 1 (2 endpoints), interface 1 alt 0 (0).
    let a0 = hex("09 04 00 00 01 FF 00 00 00");
    let a1 = hex("09 04 00 01 02 FF 00 00 00");
    let i1 = hex("09 04 01 00 00 FF 00 00 00");
    let b = assemble(&[&a0, &ep_bulk_out(), &a1, &ep_bulk_out(), &ep_bulk_in(), &i1]);
    let c = Configuration::parse(&b).unwrap();
    let v: Vec<_> = c.interfaces().map(Result::unwrap).collect();
    let got: Vec<_> = v
        .iter()
        .map(|x| {
            (
                x.interface.number(),
                x.interface.alternate_setting(),
                x.endpoints().count(),
            )
        })
        .collect();
    assert_eq!(got, [(0, 0, 1), (0, 1, 2), (1, 0, 0)]);
    assert!(v.iter().all(|x| x.issues().count() == 0));
}

// ---- negative and edge vectors ----------------------------------------------------------------

#[test]
fn n_trunc_header_promises_more_than_the_input() {
    let b = blob();
    assert_eq!(
        Configuration::parse(&b[..90]).unwrap_err(),
        Error::BadTotalLength {
            w_total_length: 93,
            reason: TotalLengthProblem::ExceedsInput { available: 90 }
        }
    );
    // Walked raw, the last endpoint is cut off.
    let last = RawDescriptors::new(&b[..90]).last().unwrap();
    assert_eq!(
        last,
        Err(Error::Truncated {
            offset: 86,
            needed: 7,
            available: 4
        })
    );
}

#[test]
fn n_zero_b_length_ends_the_walk_with_an_error() {
    let mut b = blob();
    b[18] = 0;
    let c = Configuration::parse(&b).unwrap();
    let items: Vec<_> = c.raw_descriptors().collect();
    assert_eq!(items.len(), 3);
    assert_eq!(
        items[2],
        Err(Error::BadLength {
            offset: 18,
            kind: Kind::Header,
            b_length: 0,
            min: 2
        })
    );
}

#[test]
fn n_one_b_length_cannot_carry_a_type_byte() {
    let mut b = blob();
    b[18] = 1;
    let c = Configuration::parse(&b).unwrap();
    let typed: Vec<_> = c.descriptors().collect();
    assert_eq!(typed.len(), 2); // the interface, then the error, then nothing
    assert!(matches!(
        typed[1],
        Err(Error::BadLength {
            offset: 18,
            b_length: 1,
            min: 2,
            ..
        })
    ));
}

#[test]
fn n_ccid_short_is_rejected_by_the_typed_parser() {
    let mut b = blob();
    b[18] = 0x35;
    assert_eq!(
        CcidDescriptor::from_bytes(&b[18..]).unwrap_err(),
        Error::BadLength {
            offset: 0,
            kind: Kind::Ccid,
            b_length: 0x35,
            min: 54
        }
    );
    // Walked in place the same error carries the real offset.
    let c = Configuration::parse(&b).unwrap();
    let err = c.descriptors().find_map(Result::err).unwrap();
    assert_eq!(
        err,
        Error::BadLength {
            offset: 18,
            kind: Kind::Ccid,
            b_length: 0x35,
            min: 54
        }
    );
}

#[test]
fn n_ccid_long_surplus_is_ignored_but_b_length_still_locates_the_next() {
    let mut b = blob();
    b.insert(72, 0x00);
    b[18] = 0x37;
    set_total(&mut b, 0x5E);
    let c = Configuration::parse(&b).unwrap();
    let offsets: Vec<_> = c.raw_descriptors().map(|r| r.unwrap().offset).collect();
    assert_eq!(offsets, [0, 9, 18, 73, 80, 87]);
    let v = c.interfaces().next().unwrap().unwrap();
    let d = v.smart_card().unwrap().unwrap();
    assert_eq!(d.as_bytes().len(), 55);
    assert_eq!(d.max_message_length(), 271);
    assert_eq!(d.features().bits(), 0x0012_00BE);
    assert_eq!(v.endpoints().count(), 3);
}

#[test]
fn n_ep_short_is_a_typed_error_and_the_walk_continues_by_b_length() {
    let mut b = blob();
    b[72] = 6;
    let c = Configuration::parse(&b).unwrap();
    let items: Vec<_> = c.descriptors().collect();
    assert_eq!(
        items[2],
        Err(Error::BadLength {
            offset: 72,
            kind: Kind::Endpoint,
            b_length: 6,
            min: 7
        })
    );
    // The six bytes consumed leave a stray 00 at offset 78: a framing error, then the end.
    assert_eq!(
        items[3],
        Err(Error::BadLength {
            offset: 78,
            kind: Kind::Header,
            b_length: 0,
            min: 2
        })
    );
    assert_eq!(items.len(), 4);
}

#[test]
fn n_type_wrong_typed_parser() {
    assert_eq!(
        EndpointDescriptor::from_bytes(&if_ccid()).unwrap_err(),
        Error::BadType {
            offset: 0,
            found: 4,
            expected: DescriptorType::ENDPOINT
        }
    );
}

#[test]
fn n_total_low_cuts_a_descriptor_in_half() {
    let mut b = blob();
    set_total(&mut b, 64);
    let c = Configuration::parse(&b).unwrap();
    let items: Vec<_> = c.descriptors().collect();
    assert_eq!(items.len(), 2);
    assert_eq!(
        items[1],
        Err(Error::BadTotalLength {
            w_total_length: 64,
            reason: TotalLengthProblem::EndsInsideDescriptor { offset: 18 }
        })
    );
}

#[test]
fn n_total_tiny_is_below_the_header() {
    let mut b = blob();
    set_total(&mut b, 5);
    assert_eq!(
        Configuration::parse(&b).unwrap_err(),
        Error::BadTotalLength {
            w_total_length: 5,
            reason: TotalLengthProblem::BelowHeader
        }
    );
}

#[test]
fn n_trailing_bytes_are_exposed_not_parsed() {
    let mut b = blob();
    b.extend([0xAA, 0xBB, 0xCC]);
    let c = Configuration::parse(&b).unwrap();
    assert_eq!(c.trailing(), [0xAA, 0xBB, 0xCC]);
    assert_eq!(c.as_bytes().len(), 93);
    assert_eq!(c.raw_descriptors().count(), 6);
}

#[test]
fn n_unknown_type_is_skipped_by_b_length() {
    let mut b = blob();
    for (i, x) in hex("05 24 00 00 00").into_iter().enumerate() {
        b.insert(18 + i, x);
    }
    set_total(&mut b, 0x62);
    let c = Configuration::parse(&b).unwrap();
    let d: Vec<_> = c.descriptors().map(Result::unwrap).collect();
    assert_eq!(d.len(), 6);
    assert!(matches!(d[1], Descriptor::Other(r) if r.descriptor_type == DescriptorType(0x24)));
    assert!(matches!(d[2], Descriptor::SmartCard(_)));
    let v = c.interfaces().next().unwrap().unwrap();
    assert_eq!(v.class_specific().count(), 2);
    assert!(v.smart_card().unwrap().is_ok());
}

#[test]
fn n_numep_mismatch_is_an_issue_not_an_error() {
    let mut b = blob();
    b.truncate(86);
    set_total(&mut b, 0x56);
    let c = Configuration::parse(&b).unwrap();
    let v = c.interfaces().next().unwrap().unwrap();
    assert_eq!(
        v.issues().collect::<Vec<_>>(),
        [Issue::EndpointCountMismatch {
            declared: 3,
            found: 2
        }]
    );
}

#[test]
fn bit_7_of_a_received_descriptor_type_is_ignored() {
    // constructed: the blob with bit 7 set in every `bDescriptorType` (Common Class 1.0 §3.11).
    let mut b = blob();
    for offset in [0, 9, 18, 72, 79, 86] {
        b[offset + 1] |= 0x80;
    }
    let c = Configuration::parse(&b).unwrap();
    let d: Vec<_> = c.descriptors().map(Result::unwrap).collect();
    assert!(matches!(d[0], Descriptor::Interface(_)));
    assert!(matches!(d[1], Descriptor::SmartCard(_)));
    assert!(d[2..].iter().all(|x| matches!(x, Descriptor::Endpoint(_))));
    let first = c.raw_descriptors().next().unwrap().unwrap();
    assert_eq!(first.descriptor_type, DescriptorType::CONFIGURATION);
    assert_eq!(first.bytes[1], 0x82);

    let mut other_speed = blob();
    other_speed[1] = 0x87;
    assert!(
        Configuration::parse(&other_speed)
            .unwrap()
            .header()
            .is_other_speed()
    );
}

#[test]
fn n_hid_class_keeps_type_0x21_out_of_the_ccid_parser() {
    let mut b = blob();
    b[14] = 0x03; // bInterfaceClass = HID
    let c = Configuration::parse(&b).unwrap();
    let d: Vec<_> = c.descriptors().map(Result::unwrap).collect();
    assert!(
        matches!(d[1], Descriptor::Other(r) if r.descriptor_type == DescriptorType::SMART_CARD)
    );
    let v = c.interfaces().next().unwrap().unwrap();
    assert!(v.smart_card().is_none());
    assert!(classify(&v).is_none());
}

#[test]
fn n_str_odd_payload_is_rejected() {
    assert_eq!(
        StringDescriptor::from_bytes(&hex("05 03 41 00 42")).unwrap_err(),
        Error::BadLength {
            offset: 0,
            kind: Kind::String,
            b_length: 5,
            min: 2
        }
    );
}

#[test]
fn n_iad_is_attached_to_the_interfaces_it_covers() {
    let mut b = blob();
    for (i, x) in iad().into_iter().enumerate() {
        b.insert(9 + i, x);
    }
    set_total(&mut b, 0x65);
    let c = Configuration::parse(&b).unwrap();
    let v: Vec<_> = c.interfaces().map(Result::unwrap).collect();
    assert_eq!(v.len(), 1);
    let a = v[0].association.expect("covered by the IAD");
    assert_eq!((a.first_interface(), a.function_class()), (0, 0x0B));
    assert_eq!(v[0].endpoints().count(), 3);
    assert_eq!(c.descriptors().count(), 6);
}

#[test]
fn an_iad_covers_only_its_own_range() {
    // constructed: IAD for interfaces 0..2 (count 2), then interfaces 0, 1 and 2.
    let iad2 = hex("08 0B 00 02 FF 00 00 00");
    let i = |n: u8| vec![0x09, 0x04, n, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00];
    let b = assemble(&[&iad2, &i(0), &i(1), &i(2)]);
    let c = Configuration::parse(&b).unwrap();
    let covered: Vec<_> = c
        .interfaces()
        .map(|v| v.unwrap().association.is_some())
        .collect();
    assert_eq!(covered, [true, true, false]);
}

#[test]
fn surplus_b_length_is_tolerated_by_typed_parsers() {
    // constructed: an endpoint with two extra bytes.
    let e = hex("09 05 81 03 08 00 FF AA BB");
    let d = EndpointDescriptor::from_bytes(&e).unwrap();
    assert_eq!(d.as_bytes().len(), 9);
    assert_eq!((d.number(), d.interval()), (1, 255));
}

#[test]
fn no_input_truncated_or_corrupted_makes_the_walkers_panic_or_loop() {
    let good = blob();
    let mut inputs = vec![];
    for n in 0..=good.len() {
        inputs.push(good[..n].to_vec());
    }
    for i in 0..good.len() {
        for v in [0x00, 0x01, 0x02, 0x7F, 0xFF] {
            let mut b = good.clone();
            b[i] = v;
            inputs.push(b);
        }
    }
    for b in &inputs {
        assert!(RawDescriptors::new(b).take(200).count() < 200);
        if let Ok(c) = Configuration::parse(b) {
            assert!(c.raw_descriptors().take(200).count() < 200);
            assert!(c.descriptors().take(200).count() < 200);
            for v in c.interfaces().take(200).flatten() {
                let _ = (v.smart_card(), v.issues().count(), classify(&v));
                assert!(v.endpoints().take(200).count() < 200);
            }
        }
    }
}

#[test]
fn ccid_class_descriptor_placed_after_the_endpoints_is_still_found() {
    // The CCID text does not say where the class descriptor sits among the endpoints (A2);
    // constructed: interface, endpoints, then the class descriptor.
    let b = assemble(&[
        &if_ccid(),
        &ep_bulk_out(),
        &ep_bulk_in(),
        &ep_int(),
        &ccid_short_apdu(),
    ]);
    let c = Configuration::parse(&b).unwrap();
    let v = c.interfaces().next().unwrap().unwrap();
    assert_eq!(v.smart_card().unwrap().unwrap().max_busy_slots(), 1);
    assert_eq!(v.endpoints().count(), 3);
    assert!(
        c.descriptors()
            .any(|d| matches!(d, Ok(Descriptor::SmartCard(_))))
    );
}

#[test]
fn unusual_bulk_packet_sizes_are_not_a_parse_error() {
    // USB 2.0 chapter 5 limits (A8) are not enforced; constructed: a bulk endpoint of 100 bytes.
    let e = hex("07 05 81 02 64 00 00");
    let d = EndpointDescriptor::from_bytes(&e).unwrap();
    assert_eq!(d.max_packet_size(), 100);
    assert!(d.reserved_bits_clean());
}

#[test]
fn qualifier_reserved_byte_is_an_issue() {
    let mut b = qual();
    b[9] = 1;
    let q = DeviceQualifier::from_bytes(&b).unwrap();
    assert_eq!(
        q.issues().collect::<Vec<_>>(),
        [Issue::QualifierReservedNonZero { value: 1 }]
    );
}

/// constructed: `len` bytes where byte `i` is `i + 0x40`, except the two-byte header.
fn sentinel(len: u8, ty: u8) -> Vec<u8> {
    (0..len)
        .map(|i| match i {
            0 => len,
            1 => ty,
            _ => i + 0x40,
        })
        .collect()
}

#[test]
fn sentinel_values_expose_a_field_read_from_a_neighbouring_offset() {
    // The design vectors repeat zeros (class, sub-class, protocol), which would hide such a slip.
    let b = sentinel(18, 1);
    let device = DeviceDescriptor::from_bytes(&b).unwrap();
    assert_eq!(
        (
            device.device_class(),
            device.device_sub_class(),
            device.device_protocol()
        ),
        (b[4], b[5], b[6])
    );
    assert_eq!(device.max_packet_size0(), b[7]);
    assert_eq!(device.bcd_device(), u16::from_le_bytes([b[12], b[13]]));
    assert_eq!(
        (device.manufacturer_index(), device.product_index()),
        (b[14], b[15])
    );

    let b = sentinel(10, 6);
    let qualifier = DeviceQualifier::from_bytes(&b).unwrap();
    assert_eq!(
        (
            qualifier.device_class(),
            qualifier.device_sub_class(),
            qualifier.device_protocol()
        ),
        (b[4], b[5], b[6])
    );
    assert_eq!(
        (
            qualifier.max_packet_size0(),
            qualifier.num_configurations(),
            qualifier.reserved()
        ),
        (b[7], b[8], b[9])
    );

    let b = sentinel(9, 2);
    let header = ConfigurationHeader::from_bytes(&b).unwrap();
    assert_eq!(header.total_length(), u16::from_le_bytes([b[2], b[3]]));
    assert_eq!(
        (
            header.num_interfaces(),
            header.configuration_value(),
            header.configuration_index()
        ),
        (b[4], b[5], b[6])
    );
    assert_eq!(
        (header.attributes().bits(), header.max_power_ma()),
        (b[7], u16::from(b[8]) * 2)
    );

    let b = sentinel(9, 4);
    let interface = InterfaceDescriptor::from_bytes(&b).unwrap();
    assert_eq!(
        (
            interface.number(),
            interface.alternate_setting(),
            interface.num_endpoints()
        ),
        (b[2], b[3], b[4])
    );
    assert_eq!(
        (
            interface.class(),
            interface.sub_class(),
            interface.protocol(),
            interface.index()
        ),
        (b[5], b[6], b[7], b[8])
    );

    let b = sentinel(8, 11);
    let assoc = InterfaceAssociation::from_bytes(&b).unwrap();
    assert_eq!(
        (assoc.first_interface(), assoc.interface_count()),
        (b[2], b[3])
    );
    assert_eq!(
        (assoc.function_class(), assoc.function_sub_class()),
        (b[4], b[5])
    );
    assert_eq!(
        (assoc.function_protocol(), assoc.function_index()),
        (b[6], b[7])
    );

    let b = sentinel(7, 5);
    let endpoint = EndpointDescriptor::from_bytes(&b).unwrap();
    assert_eq!(
        (
            endpoint.address(),
            endpoint.attributes(),
            endpoint.interval()
        ),
        (b[2], b[3], b[6])
    );
    assert_eq!(
        endpoint.raw_max_packet_size(),
        u16::from_le_bytes([b[4], b[5]])
    );
}

// ---- bcdUSB (USB 2.0 §9.6.1, §9.6.2) --------------------------------------------------------

#[test]
fn device_bcd_usb_is_checked_for_decimal_digits_and_not_for_a_floor() {
    let with = |bcd: u16| {
        let mut b = dev();
        b[2..4].copy_from_slice(&bcd.to_le_bytes());
        b
    };
    for ok in [0x0100, 0x0110, 0x0200, 0x0213, 0x0320, 0x9999] {
        let b = with(ok);
        let d = DeviceDescriptor::from_bytes(&b).unwrap();
        assert_eq!(d.issues().count(), 0, "{ok:#06x}");
    }
    // One bad nibble in each of the four positions.
    for bad in [0x0A00, 0x02A0, 0x0F00, 0xA200, 0x020B] {
        let b = with(bad);
        let d = DeviceDescriptor::from_bytes(&b).unwrap();
        assert_eq!(
            d.issues().collect::<Vec<_>>(),
            [Issue::BcdUsbNotBcd { value: bad }],
            "{bad:#06x}"
        );
    }
}

#[test]
fn qualifier_bcd_usb_must_be_at_least_0200() {
    let with = |bcd: u16| {
        let mut b = qual();
        b[2..4].copy_from_slice(&bcd.to_le_bytes());
        b
    };
    for ok in [0x0200, 0x0201, 0x0210, 0x0320] {
        let b = with(ok);
        assert_eq!(
            DeviceQualifier::from_bytes(&b).unwrap().issues().count(),
            0,
            "{ok:#06x}"
        );
    }
    for low in [0x0000, 0x0110, 0x0199] {
        let b = with(low);
        let issues: Vec<_> = DeviceQualifier::from_bytes(&b).unwrap().issues().collect();
        assert_eq!(
            issues,
            [Issue::QualifierBcdUsbBelow2_0 { value: low }],
            "{low:#06x}"
        );
    }
    // Below 0200h and not decimal: both findings, then the reserved byte when it is set.
    let mut b = with(0x01FF);
    b[9] = 1;
    assert_eq!(
        DeviceQualifier::from_bytes(&b)
            .unwrap()
            .issues()
            .collect::<Vec<_>>(),
        [
            Issue::QualifierBcdUsbBelow2_0 { value: 0x01FF },
            Issue::BcdUsbNotBcd { value: 0x01FF },
            Issue::QualifierReservedNonZero { value: 1 }
        ]
    );
}

// ---- Interface Association checks (USB 3.2 §9.6.4) -------------------------------------------

/// constructed: an interface descriptor, class `FFh`, `n` its number.
fn plain_interface(n: u8) -> Vec<u8> {
    vec![0x09, 0x04, n, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00]
}

/// constructed: an Interface Association for `count` interfaces from `first`, function class `class`.
fn association(first: u8, count: u8, class: u8) -> Vec<u8> {
    vec![0x08, 0x0B, first, count, class, 0x00, 0x00, 0x00]
}

#[test]
fn iad_function_class_zero_is_an_issue() {
    let mut b = iad();
    assert_eq!(
        InterfaceAssociation::from_bytes(&b)
            .unwrap()
            .issues()
            .count(),
        0
    );
    b[4] = 0xFF; // vendor-specific is allowed
    assert_eq!(
        InterfaceAssociation::from_bytes(&b)
            .unwrap()
            .issues()
            .count(),
        0
    );
    b[4] = 0;
    assert_eq!(
        InterfaceAssociation::from_bytes(&b)
            .unwrap()
            .issues()
            .collect::<Vec<_>>(),
        [Issue::AssociationFunctionClassZero { first_interface: 0 }]
    );
}

#[test]
fn a_well_formed_association_has_no_issues() {
    let a = association(1, 2, 0x0B);
    let (i0, i1, i2) = (plain_interface(0), plain_interface(1), plain_interface(2));
    // Interface 0 is outside the association and may come first; alternate settings of 1 and
    // an association listed after another are fine.
    let b = assemble(&[&i0, &a, &i1, &i2, &i1]);
    let c = Configuration::parse(&b).unwrap();
    assert_eq!(c.association_issues().count(), 0);
    // No association at all.
    let b = assemble(&[&i0, &i1]);
    assert_eq!(
        Configuration::parse(&b)
            .unwrap()
            .association_issues()
            .count(),
        0
    );
}

#[test]
fn an_association_whose_interfaces_are_not_all_present_is_reported_per_number() {
    // constructed: count 3 from 0, but interface 1 was never described.
    let a = association(0, 3, 0x0B);
    let b = assemble(&[&a, &plain_interface(0), &plain_interface(2)]);
    let c = Configuration::parse(&b).unwrap();
    assert_eq!(
        c.association_issues().collect::<Vec<_>>(),
        [Issue::AssociationInterfaceMissing {
            first_interface: 0,
            number: 1
        }]
    );
    // The range runs past 255: number 256 cannot exist.
    let a = association(255, 2, 0x0B);
    let b = assemble(&[&a, &plain_interface(255)]);
    assert_eq!(
        Configuration::parse(&b)
            .unwrap()
            .association_issues()
            .collect::<Vec<_>>(),
        [Issue::AssociationInterfaceMissing {
            first_interface: 255,
            number: 256
        }]
    );
}

#[test]
fn an_association_after_an_interface_it_covers_is_reported() {
    // constructed: interface 0 is described, then the association for 0..2, then interface 1.
    let a = association(0, 2, 0x0B);
    let b = assemble(&[&plain_interface(0), &a, &plain_interface(1)]);
    let c = Configuration::parse(&b).unwrap();
    assert_eq!(
        c.association_issues().collect::<Vec<_>>(),
        [Issue::AssociationFollowsInterface {
            first_interface: 0,
            number: 0
        }]
    );
}

#[test]
fn association_issues_combine_class_and_each_association_in_order() {
    let a0 = association(0, 1, 0);
    let a1 = association(1, 2, 0x0B);
    let b = assemble(&[
        &a0,
        &plain_interface(0),
        &a1,
        &plain_interface(1),
        &plain_interface(3),
    ]);
    let c = Configuration::parse(&b).unwrap();
    assert_eq!(
        c.association_issues().collect::<Vec<_>>(),
        [
            Issue::AssociationFunctionClassZero { first_interface: 0 },
            Issue::AssociationInterfaceMissing {
                first_interface: 1,
                number: 2
            }
        ]
    );
}

// ---- minimum lengths (A3) and global descriptors -----------------------------------------------

#[test]
fn each_typed_view_refuses_one_byte_less_than_the_sum_of_its_table() {
    // A3: 18, 10, 9, 9, 9, 7, 8 and 54 are the sums of the field tables (USB 2.0 Tables 9-8,
    // 9-9, 9-10, 9-11, 9-12, 9-13; USB 3.2 Table 9-24; CCID 1.1 Table 5.1-1). Constructed: a
    // descriptor of the right type whose bLength is one short, then one of the right size.
    let framed = |len: u8, ty: u8| {
        let mut v = vec![0u8; usize::from(len)];
        v[0] = len;
        v[1] = ty;
        v
    };
    let short = |len: u8, kind: Kind, min: u8| Error::BadLength {
        offset: 0,
        kind,
        b_length: len,
        min,
    };
    let cases: [(u8, u8, Kind); 8] = [
        (18, 1, Kind::Device),
        (10, 6, Kind::DeviceQualifier),
        (9, 2, Kind::Configuration),
        (9, 7, Kind::OtherSpeedConfiguration),
        (9, 4, Kind::Interface),
        (7, 5, Kind::Endpoint),
        (8, 11, Kind::InterfaceAssociation),
        (54, 0x21, Kind::Ccid),
    ];
    for (min, ty, kind) in cases {
        let ok = framed(min, ty);
        let bad = framed(min - 1, ty);
        let (got_ok, got_bad) = match ty {
            1 => (
                DeviceDescriptor::from_bytes(&ok).map(|_| ()),
                DeviceDescriptor::from_bytes(&bad).map(|_| ()),
            ),
            6 => (
                DeviceQualifier::from_bytes(&ok).map(|_| ()),
                DeviceQualifier::from_bytes(&bad).map(|_| ()),
            ),
            2 | 7 => (
                ConfigurationHeader::from_bytes(&ok).map(|_| ()),
                ConfigurationHeader::from_bytes(&bad).map(|_| ()),
            ),
            4 => (
                InterfaceDescriptor::from_bytes(&ok).map(|_| ()),
                InterfaceDescriptor::from_bytes(&bad).map(|_| ()),
            ),
            5 => (
                EndpointDescriptor::from_bytes(&ok).map(|_| ()),
                EndpointDescriptor::from_bytes(&bad).map(|_| ()),
            ),
            11 => (
                InterfaceAssociation::from_bytes(&ok).map(|_| ()),
                InterfaceAssociation::from_bytes(&bad).map(|_| ()),
            ),
            _ => (
                CcidDescriptor::from_bytes(&ok).map(|_| ()),
                CcidDescriptor::from_bytes(&bad).map(|_| ()),
            ),
        };
        assert_eq!(got_ok, Ok(()), "{kind:?} at its full size");
        assert_eq!(got_bad, Err(short(min - 1, kind, min)), "{kind:?}");
    }
}

#[test]
fn global_descriptors_are_those_between_the_header_and_the_first_interface() {
    // constructed: two vendor descriptors (type 0x24) after the header, then an interface
    // with a vendor descriptor of its own.
    let g1 = hex("04 24 AA BB");
    let g2 = hex("03 25 CC");
    let own = hex("03 24 DD");
    let b = assemble(&[&g1, &g2, &if_ccid(), &own]);
    let c = Configuration::parse(&b).unwrap();
    let globals: Vec<_> = c
        .global_descriptors()
        .map(|r| {
            let r = r.unwrap();
            (r.offset, r.bytes.to_vec())
        })
        .collect();
    assert_eq!(globals, [(9, g1.clone()), (13, g2.clone())]);
    // The interface's own descriptor is its class-specific one, not a global.
    let v = c.interfaces().next().unwrap().unwrap();
    assert_eq!(v.class_specific().count(), 1);
}

#[test]
fn global_descriptors_end_at_an_association_as_well() {
    // constructed: one global descriptor, then an IAD, then its interface.
    let g = hex("04 24 AA BB");
    let b = assemble(&[&g, &iad(), &if_ccid()]);
    let c = Configuration::parse(&b).unwrap();
    assert_eq!(c.global_descriptors().count(), 1);
    // A configuration that starts with its interface has none, and so does a bare header.
    let b = assemble(&[&if_ccid(), &hex("04 24 AA BB")]);
    assert_eq!(
        Configuration::parse(&b)
            .unwrap()
            .global_descriptors()
            .count(),
        0
    );
    let b = assemble(&[]);
    assert_eq!(
        Configuration::parse(&b)
            .unwrap()
            .global_descriptors()
            .count(),
        0
    );
}

#[test]
fn global_descriptors_report_a_framing_error_once_and_stop() {
    // constructed: a global descriptor whose bLength is 0, after one good one.
    let b = assemble(&[&hex("03 24 AA"), &hex("00 24 00"), &if_ccid()]);
    let c = Configuration::parse(&b).unwrap();
    let items: Vec<_> = c.global_descriptors().collect();
    assert_eq!(items.len(), 2);
    assert!(items[0].is_ok());
    assert!(matches!(items[1], Err(Error::BadLength { offset: 12, .. })));
}

#[test]
fn a_configuration_with_no_interface_has_everything_after_the_header_as_global() {
    let b = assemble(&[&hex("03 24 AA"), &hex("03 24 BB")]);
    let c = Configuration::parse(&b).unwrap();
    assert_eq!(c.global_descriptors().count(), 2);
}

#[test]
fn association_issues_of_a_full_size_configuration_end_in_linear_time() {
    // constructed: as many associations as wTotalLength holds, each claiming 255 interfaces that
    // are not there. A walk of the whole configuration for each claimed number takes minutes.
    const ASSOCIATIONS: usize = (65_535 - 9) / 8;
    let many = hex("08 0B 00 FF 0B 00 00 00").repeat(ASSOCIATIONS);
    let b = assemble(&[&many]);
    let c = Configuration::parse(&b).unwrap();
    let start = std::time::Instant::now();
    let mut found = 0;
    for _ in c.association_issues() {
        found += 1;
        assert!(
            found % 256 != 0 || start.elapsed().as_secs() < 30,
            "{found} issues after 30 s"
        );
    }
    assert_eq!(found, ASSOCIATIONS * 255);
}

#[test]
fn a_class_descriptor_after_a_malformed_interface_is_not_typed_by_the_one_before() {
    // constructed: a CCID interface, then an interface descriptor of bLength 5 (class unread),
    // then a type 0x21 descriptor that belongs to it.
    let b = assemble(&[&if_ccid(), &hex("05 04 01 00 00"), &ccid_short_apdu()]);
    let c = Configuration::parse(&b).unwrap();
    let items: Vec<_> = c.descriptors().collect();
    assert_eq!(items.len(), 3);
    assert!(items[1].is_err());
    assert!(
        matches!(items[2], Ok(Descriptor::Other(_))),
        "{:?}",
        items[2]
    );
}
