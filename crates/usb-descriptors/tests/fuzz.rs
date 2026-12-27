//! Deterministic pseudo-random sweep: arbitrary bytes into every parser, walker and validator
//! (no panic, offsets in range), arbitrary field values into every encoder (read back, and
//! `wTotalLength` equals the blob). No dependencies: a xorshift generator with fixed seeds.

// A pseudo-random generator narrows 64-bit draws on purpose, and the field-by-field cases name many
// bindings.
#![allow(
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::too_many_lines
)]

use usb_descriptors::{
    AssociationFields, CcidContext, CcidDescriptor, CcidFields, Configuration,
    ConfigurationBuilder, ConfigurationFields, Descriptor, DescriptorType, DeviceDescriptor,
    DeviceFields, DeviceQualifier, Encode, EndpointDescriptor, EndpointFields, Error,
    InterfaceAssociation, InterfaceDescriptor, InterfaceFields, Profile, QualifierFields,
    RawDescriptors, Speed, StringDescriptor, classify, encode_lang_ids, encode_string,
};

static COMPARED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn byte(&mut self) -> u8 {
        // Bias towards small and boundary values so lengths and types line up often.
        match self.below(6) {
            0 => 0,
            1 => 0xFF,
            2 => self.below(16) as u8,
            3 => [2, 4, 5, 7, 9, 11, 0x21, 0x36][self.below(8)],
            _ => self.next() as u8,
        }
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

fn exercise_config(blob: &[u8]) {
    let Ok(cfg) = Configuration::parse(blob) else {
        return;
    };
    let total = usize::from(cfg.header().total_length());
    assert_eq!(cfg.as_bytes().len(), total);
    assert_eq!(cfg.trailing().len(), blob.len() - total);
    let _ = cfg.header().issues().count();
    let _ = cfg.header().max_power_ma();
    let _ = cfg.association_issues().count();
    let mut end = 0;
    for r in cfg.raw_descriptors() {
        match r {
            Ok(d) => {
                assert_eq!(d.offset, end);
                end += d.bytes.len();
                assert!(end <= total);
            }
            Err(_) => break,
        }
    }
    for g in cfg.global_descriptors() {
        let _ = g;
    }
    for d in cfg.descriptors() {
        if let Ok(Descriptor::Endpoint(e)) = d {
            for s in [Speed::Low, Speed::Full, Speed::High] {
                let _ = e
                    .interval_rule(s)
                    .map(usb_descriptors::IntervalRule::period_micros);
            }
            let _ = (e.reserved_bits_clean(), e.additional_transactions());
        }
        if let Ok(Descriptor::SmartCard(c)) = d {
            let _ = c.validate(&CcidContext::default()).count();
        }
    }
    differential_grouping(&cfg);
    for v in cfg.interfaces() {
        let Ok(v) = v else { continue };
        let _ = v.issues().count();
        let _ = v.iccd_violations().count();
        let eps: Vec<EndpointDescriptor<'_>> = v.endpoints().filter_map(Result::ok).collect();
        let _ = v.class_specific().count();
        let _ = classify(&v);
        if let Some(Ok(c)) = v.smart_card() {
            for profile in [Profile::Ccid, Profile::Iccd] {
                let ctx = CcidContext {
                    config_remote_wakeup: Some(cfg.header().attributes().remote_wakeup()),
                    interface: Some(v.interface),
                    endpoints: Some(&eps),
                    profile,
                };
                let _ = c.validate(&ctx).count();
            }
            let _ = c.iccd_violations(v.interface.protocol()).count();
            let _ = (
                c.lcd_layout(),
                c.slot_count(),
                c.features().exchange_level(),
            );
        }
    }
}

#[test]
fn arbitrary_bytes_never_panic_any_parser() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..60_000 {
        let n = rng.below(130);
        let b = rng.bytes(n);
        let mut end = 0;
        for r in RawDescriptors::new(&b) {
            match r {
                Ok(d) => {
                    assert_eq!(d.offset, end);
                    assert_eq!(d.bytes.len(), usize::from(d.b_length()));
                    end += d.bytes.len();
                    assert!(end <= b.len());
                }
                Err(_) => break,
            }
        }
        let _ = DeviceDescriptor::from_bytes(&b).map(|d| d.issues().count());
        let _ = DeviceQualifier::from_bytes(&b).map(|d| d.issues().count());
        let _ = InterfaceDescriptor::from_bytes(&b);
        let _ = InterfaceAssociation::from_bytes(&b).map(|d| (d.issues().count(), d.covers(255)));
        let _ = EndpointDescriptor::from_bytes(&b);
        let _ = CcidDescriptor::from_bytes(&b).map(|d| d.validate(&CcidContext::default()).count());
        if let Ok(s) = StringDescriptor::from_bytes(&b) {
            let _ = (s.chars().count(), s.lang_ids().count());
        }
        exercise_config(&b);
    }
}

/// A blob that starts like a configuration with a plausible `wTotalLength`, so the walkers
/// get past `Configuration::parse` most of the time.
#[test]
fn configuration_shaped_bytes_never_panic_the_walkers() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
    for _ in 0..60_000 {
        let body = rng.below(160);
        let mut b = vec![9, [2, 7, 2, 2][rng.below(4)], 0, 0];
        b.extend(rng.bytes(5));
        if rng.below(8) == 0 {
            b[0] = rng.byte();
        }
        // Descriptors stitched from valid-looking headers.
        while b.len() < 9 + body {
            let ty = [4u8, 5, 11, 0x21, 0x24, 0xFF][rng.below(6)];
            let len = [9usize, 7, 8, 54, 2, 3][rng.below(6)] + rng.below(2) * rng.below(3);
            let mut d = rng.bytes(len);
            d[0] = if rng.below(10) == 0 {
                rng.byte()
            } else {
                len as u8
            };
            d[1] = ty;
            if ty == 4 && len > 5 && rng.below(2) == 0 {
                d[5] = 0x0B;
            }
            b.extend(d);
        }
        let total = match rng.below(4) {
            0 => rng.next() as u16,
            1 => (b.len() as u16).saturating_sub(rng.below(4) as u16),
            _ => b.len() as u16,
        };
        b[2..4].copy_from_slice(&total.to_le_bytes());
        exercise_config(&b);
    }
    // The differential check must actually have run, or this test proves nothing.
    assert!(COMPARED.load(std::sync::atomic::Ordering::Relaxed) > 500);
}

#[test]
fn every_encoder_reads_back_and_the_builder_total_matches() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    for _ in 0..20_000 {
        let dev = DeviceFields {
            bcd_usb: rng.next() as u16,
            device_class: rng.byte(),
            device_sub_class: rng.byte(),
            device_protocol: rng.byte(),
            max_packet_size0: rng.byte(),
            vendor_id: rng.next() as u16,
            product_id: rng.next() as u16,
            bcd_device: rng.next() as u16,
            manufacturer_index: rng.byte(),
            product_index: rng.byte(),
            serial_index: rng.byte(),
            num_configurations: rng.byte(),
        };
        let mut buf = [0xAAu8; 80];
        let n = dev.encode_into(&mut buf).unwrap();
        assert_eq!(n, 18);
        let d = DeviceDescriptor::from_bytes(&buf[..n]).unwrap();
        assert_eq!(
            (d.bcd_usb(), d.vendor_id(), d.product_id(), d.bcd_device()),
            (dev.bcd_usb, dev.vendor_id, dev.product_id, dev.bcd_device)
        );
        assert_eq!(d.num_configurations(), dev.num_configurations);
        assert_eq!(d.serial_index(), dev.serial_index);

        let q = QualifierFields {
            bcd_usb: rng.next() as u16,
            num_configurations: rng.byte(),
            max_packet_size0: rng.byte(),
            ..Default::default()
        };
        let n = q.encode_into(&mut buf).unwrap();
        let qd = DeviceQualifier::from_bytes(&buf[..n]).unwrap();
        assert_eq!(
            (qd.bcd_usb(), qd.num_configurations(), qd.reserved()),
            (q.bcd_usb, q.num_configurations, 0)
        );

        let ep = EndpointFields {
            address: rng.byte(),
            attributes: rng.byte(),
            max_packet_size: rng.next() as u16,
            interval: rng.byte(),
        };
        let n = ep.encode_into(&mut buf).unwrap();
        let e = EndpointDescriptor::from_bytes(&buf[..n]).unwrap();
        assert_eq!(
            (
                e.address(),
                e.attributes(),
                e.raw_max_packet_size(),
                e.interval()
            ),
            (ep.address, ep.attributes, ep.max_packet_size, ep.interval)
        );

        let cf = CcidFields {
            bcd_ccid: rng.next() as u16,
            max_slot_index: rng.byte(),
            voltage_support: rng.byte(),
            protocols: rng.next() as u32,
            default_clock_khz: rng.next() as u32,
            maximum_clock_khz: rng.next() as u32,
            num_clocks_supported: rng.byte(),
            data_rate_bps: rng.next() as u32,
            max_data_rate_bps: rng.next() as u32,
            num_data_rates_supported: rng.byte(),
            max_ifsd: rng.next() as u32,
            synch_protocols: rng.next() as u32,
            mechanical: rng.next() as u32,
            features: rng.next() as u32,
            max_message_length: rng.next() as u32,
            class_get_response: rng.byte(),
            class_envelope: rng.byte(),
            lcd_layout: rng.next() as u16,
            pin_support: rng.byte(),
            max_busy_slots: rng.byte(),
        };
        let n = cf.encode_into(&mut buf).unwrap();
        let c = CcidDescriptor::from_bytes(&buf[..n]).unwrap();
        assert_eq!(c.bcd_ccid(), cf.bcd_ccid);
        assert_eq!(c.max_slot_index(), cf.max_slot_index);
        assert_eq!(c.voltage_support().0, cf.voltage_support);
        assert_eq!(c.protocols().0, cf.protocols);
        assert_eq!(c.default_clock_khz(), cf.default_clock_khz);
        assert_eq!(c.maximum_clock_khz(), cf.maximum_clock_khz);
        assert_eq!(c.num_clocks_supported(), cf.num_clocks_supported);
        assert_eq!(c.data_rate_bps(), cf.data_rate_bps);
        assert_eq!(c.max_data_rate_bps(), cf.max_data_rate_bps);
        assert_eq!(c.num_data_rates_supported(), cf.num_data_rates_supported);
        assert_eq!(c.max_ifsd(), cf.max_ifsd);
        assert_eq!(c.synch_protocols().0, cf.synch_protocols);
        assert_eq!(c.mechanical().0, cf.mechanical);
        assert_eq!(c.features().0, cf.features);
        assert_eq!(c.max_message_length(), cf.max_message_length);
        assert_eq!(c.class_get_response(), cf.class_get_response);
        assert_eq!(c.class_envelope(), cf.class_envelope);
        assert_eq!(c.pin_support().0, cf.pin_support);
        assert_eq!(c.max_busy_slots(), cf.max_busy_slots);
        match c.lcd_layout() {
            None => assert_eq!(cf.lcd_layout, 0),
            Some(l) => assert_eq!(
                u16::from_be_bytes([l.lines, l.chars_per_line]),
                cf.lcd_layout
            ),
        }

        // A whole configuration.
        let mut out = vec![0x55u8; 4000];
        let header = ConfigurationFields {
            other_speed: rng.below(2) == 0,
            total_length: rng.next() as u16,
            num_interfaces: rng.byte(),
            configuration_value: rng.byte(),
            configuration_index: rng.byte(),
            attributes: rng.byte(),
            max_power: rng.byte(),
        };
        let mut b = ConfigurationBuilder::new(&mut out, &header).unwrap();
        let mut expect = 9usize;
        let mut kinds = Vec::new();
        for _ in 0..rng.below(12) {
            match rng.below(6) {
                0 => {
                    b.push(&InterfaceFields {
                        number: rng.byte(),
                        class: rng.byte(),
                        ..Default::default()
                    })
                    .unwrap();
                    expect += 9;
                    kinds.push(4u8);
                }
                1 => {
                    b.push(&ep).unwrap();
                    expect += 7;
                    kinds.push(5);
                }
                2 => {
                    b.push(&AssociationFields {
                        function_class: rng.byte(),
                        ..Default::default()
                    })
                    .unwrap();
                    expect += 8;
                    kinds.push(11);
                }
                3 => {
                    b.push(&cf).unwrap();
                    expect += 54;
                    kinds.push(0x21);
                }
                4 => {
                    let len = 2 + rng.below(40);
                    let mut raw = rng.bytes(len);
                    raw[0] = len as u8;
                    raw[1] = 0x30;
                    b.push_raw(&raw).unwrap();
                    expect += len;
                    kinds.push(0x30);
                }
                _ => {
                    let k = 2 + rng.below(5);
                    let mut raw = rng.bytes(k);
                    let l = raw.len();
                    raw[0] = l as u8;
                    // wrong length byte must be refused and append nothing
                    raw[0] = raw[0].wrapping_add(1 + rng.below(3) as u8);
                    assert!(b.push_raw(&raw).is_err());
                }
            }
            assert_eq!(b.written(), expect);
        }
        let blob = b.finish();
        assert_eq!(blob.len(), expect);
        let cfg = Configuration::parse(blob).unwrap();
        assert_eq!(usize::from(cfg.header().total_length()), expect);
        assert_eq!(cfg.header().is_other_speed(), header.other_speed);
        let got: Vec<u8> = cfg
            .raw_descriptors()
            .skip(1)
            .map(|r| r.unwrap().descriptor_type.0)
            .collect();
        assert_eq!(got, kinds);
        assert_eq!(cfg.trailing(), &[] as &[u8]);
        let _ = DescriptorType::DEVICE;
    }
}

#[test]
fn string_encoders_round_trip_and_enforce_the_limit() {
    let mut rng = Rng(0x0F0F_1234_ABCD_9876);
    let alphabet = [
        'a',
        'Z',
        '0',
        ' ',
        '\0',
        'é',
        'ß',
        '€',
        '\u{FFFF}',
        '\u{10000}',
        '😀',
        '\u{10FFFF}',
        '\u{D7FF}',
        '\u{E000}',
    ];
    for _ in 0..30_000 {
        let n = rng.below(140);
        let s: String = (0..n)
            .map(|_| alphabet[rng.below(alphabet.len())])
            .collect();
        let units = s.encode_utf16().count();
        let mut out = [0u8; 300];
        match encode_string(&s, &mut out) {
            Ok(w) => {
                assert!(units <= 126);
                assert_eq!(w, 2 + 2 * units);
                assert_eq!(usize::from(out[0]), w);
                assert_eq!(out[1], 3);
                let d = StringDescriptor::from_bytes(&out[..w]).unwrap();
                assert_eq!(d.chars().collect::<String>(), s);
            }
            Err(Error::Build(usb_descriptors::BuildError::StringTooLong { units: u })) => {
                assert!(units > 126);
                assert_eq!(u, units);
            }
            Err(e) => panic!("{e:?}"),
        }
        let ids: Vec<u16> = (0..rng.below(130)).map(|_| rng.next() as u16).collect();
        let mut out = [0u8; 300];
        if let Ok(w) = encode_lang_ids(&ids, &mut out) {
            let d = StringDescriptor::from_bytes(&out[..w]).unwrap();
            assert_eq!(d.lang_ids().collect::<Vec<_>>(), ids);
        } else {
            assert!(ids.len() > 126);
        }
        // A buffer one byte short is refused.
        if units <= 126 {
            let mut small = vec![0u8; 2 + 2 * units - 1];
            assert!(encode_string(&s, &mut small).is_err());
        }
    }
}

/// A naive reference for `interfaces()`: split the raw walk at every interface descriptor and
/// compare what each view reports with the plain slice of descriptors.
fn differential_grouping(cfg: &Configuration<'_>) {
    let raws: Vec<_> = cfg.raw_descriptors().collect();
    if raws.iter().any(Result::is_err) {
        return;
    }
    let raws: Vec<_> = raws.into_iter().map(Result::unwrap).skip(1).collect();
    let mut want: Vec<Vec<usize>> = Vec::new(); // per interface: types of the descriptors after it
    let mut well_formed = true;
    for r in &raws {
        match r.descriptor_type.0 {
            4 => {
                if r.bytes.len() < 9 {
                    well_formed = false;
                }
                want.push(Vec::new());
            }
            11 => {
                if r.bytes.len() < 8 {
                    well_formed = false;
                }
                want.push(Vec::new());
                let last = want.len() - 1;
                want[last].push(usize::MAX); // marker: an association slot, dropped below
            }
            t => {
                if let Some(w) = want.last_mut() {
                    w.push(usize::from(t));
                }
            }
        }
    }
    if !well_formed {
        return;
    }
    // Association slots are not interface views; drop them and fold their trailing run away.
    let mut views: Vec<Vec<usize>> = Vec::new();
    for w in want {
        if w.first() == Some(&usize::MAX) {
            continue;
        }
        views.push(w);
    }
    COMPARED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let got: Vec<_> = cfg.interfaces().collect();
    // An interface that follows an association keeps its own run; descriptors that sit between an
    // association and the next interface belong to nobody, which the loop above mirrors.
    assert_eq!(got.len(), views.len());
    for (g, w) in got.iter().zip(&views) {
        let g = g.as_ref().unwrap();
        let eps = w.iter().filter(|t| **t == 5).count();
        assert_eq!(g.endpoints().count(), eps);
        assert_eq!(g.class_specific().count(), w.len() - eps);
    }
}

/// Valid configurations, then damaged: bit flips, cuts, insertions, and `bLength` and `wTotalLength`
/// values that lie. Random bytes rarely get as far as a whole smart-card interface; these start from one.
#[test]
fn damaged_valid_configurations_never_panic_the_walkers() {
    let mut rng = Rng(0x0CC1_D000_5EED_0001);
    // constructed: an association, a CCID interface with its class descriptor and three endpoints
    let mut out = [0u8; 200];
    let header = ConfigurationFields {
        num_interfaces: 1,
        configuration_value: 1,
        attributes: 0x80,
        max_power: 50,
        ..Default::default()
    };
    let mut b = ConfigurationBuilder::new(&mut out, &header).unwrap();
    b.push(&AssociationFields {
        interface_count: 1,
        function_class: 0x0B,
        ..Default::default()
    })
    .unwrap();
    b.push(&InterfaceFields {
        class: 0x0B,
        num_endpoints: 3,
        ..Default::default()
    })
    .unwrap();
    b.push(&CcidFields {
        bcd_ccid: 0x0110,
        voltage_support: 7,
        protocols: 3,
        default_clock_khz: 4000,
        maximum_clock_khz: 8000,
        data_rate_bps: 10_753,
        max_data_rate_bps: 344_105,
        max_ifsd: 254,
        features: 0x0001_00BE,
        max_message_length: 271,
        ..Default::default()
    })
    .unwrap();
    for (address, attributes) in [(0x02, 2), (0x82, 2), (0x81, 3)] {
        b.push(&EndpointFields {
            address,
            attributes,
            max_packet_size: 64,
            interval: 8,
        })
        .unwrap();
    }
    let valid = b.finish().to_vec();
    let mut smart_cards = 0;
    for _ in 0..60_000 {
        let mut blob = valid.clone();
        for _ in 0..=rng.below(3) {
            let at = rng.below(blob.len());
            match rng.below(6) {
                0 => blob[at] ^= 1 << rng.below(8),
                1 => blob[at] = rng.byte(),
                2 => blob.truncate(at.max(1)),
                3 => blob.insert(at, rng.byte()),
                4 => {
                    blob.remove(at);
                }
                // a descriptor again, somewhere else
                _ => {
                    let end = (at + 2 + rng.below(60)).min(blob.len());
                    let copy = blob[at..end].to_vec();
                    let to = rng.below(blob.len() + 1);
                    blob.splice(to..to, copy);
                }
            }
            if blob.is_empty() {
                blob.push(9);
            }
        }
        if rng.below(4) != 0 && blob.len() >= 4 {
            let total = blob.len() as u16;
            blob[2..4].copy_from_slice(&total.to_le_bytes());
        }
        if let Ok(cfg) = Configuration::parse(&blob) {
            smart_cards += cfg
                .interfaces()
                .filter_map(Result::ok)
                .filter(|v| matches!(v.smart_card(), Some(Ok(_))))
                .count();
        }
        exercise_config(&blob);
    }
    assert!(smart_cards > 10_000, "{smart_cards}");
}
