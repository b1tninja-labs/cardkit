//! The CCID class descriptor, `validate` and `classify`, through the public API only.
//! All vectors are constructed (see `common`).

mod common;

use common::{
    assemble, blob, blob_iccd_bulk, ccid_iccd_bulk, ccid_pinpad, ccid_short_apdu, ep_bulk_in,
    ep_bulk_out, ep_int, if_ccid,
};
use usb_descriptors::{
    CcidContext, CcidDescriptor, CcidViolation, Classification, Confidence, Configuration,
    EndpointDescriptor, ExchangeLevel, Features, InterfaceDescriptor, Profile, SmartCardKind,
    classify,
};

/// Writes `bytes` into a copy of `d` at `off`.
fn with(d: &[u8], off: usize, bytes: &[u8]) -> Vec<u8> {
    let mut v = d.to_vec();
    v[off..off + bytes.len()].copy_from_slice(bytes);
    v
}

fn violations(d: &[u8], ctx: &CcidContext<'_>) -> Vec<CcidViolation> {
    CcidDescriptor::from_bytes(d)
        .unwrap()
        .validate(ctx)
        .collect()
}

fn eps(bytes: &[Vec<u8>]) -> Vec<EndpointDescriptor<'_>> {
    bytes
        .iter()
        .map(|b| EndpointDescriptor::from_bytes(b).unwrap())
        .collect()
}

fn classify_blob(b: &[u8]) -> Option<Classification> {
    let c = Configuration::parse(b).unwrap();
    let v = c.interfaces().next().unwrap().unwrap();
    classify(&v)
}

// ---- field offsets ----------------------------------------------------------------------------

#[test]
fn short_apdu_descriptor_fields_sit_at_the_offsets_of_table_5_1_1() {
    let b = ccid_short_apdu();
    assert_eq!(b.len(), 54);
    let d = CcidDescriptor::from_bytes(&b).unwrap();
    assert_eq!(d.bcd_ccid(), 0x0110);
    assert_eq!((d.max_slot_index(), d.slot_count()), (0, 1));
    let v = d.voltage_support();
    assert!(v.v5_0() && v.v3_0() && v.v1_8());
    let p = d.protocols();
    assert!(p.t0() && p.t1());
    assert_eq!(
        (d.default_clock_khz(), d.maximum_clock_khz()),
        (3580, 14320)
    );
    assert_eq!(d.num_clocks_supported(), 0);
    assert_eq!((d.data_rate_bps(), d.max_data_rate_bps()), (9600, 115_200));
    assert_eq!(d.num_data_rates_supported(), 0);
    assert_eq!(d.max_ifsd(), 254);
    assert_eq!(d.synch_protocols().bits(), 0);
    assert_eq!(d.mechanical().unknown_bits(), 0);
    assert_eq!(d.features().bits(), 0x0012_00BE);
    assert_eq!(d.max_message_length(), 271);
    assert_eq!((d.class_get_response(), d.class_envelope()), (0xFF, 0xFF));
    assert_eq!(d.lcd_layout(), None);
    assert_eq!(d.pin_support().0, 0);
    assert_eq!(d.max_busy_slots(), 1);
}

#[test]
fn short_apdu_features_decode_to_short_apdu_level_with_wakeup() {
    let f = CcidDescriptor::from_bytes(&ccid_short_apdu())
        .unwrap()
        .features();
    assert_eq!(f.exchange_level(), ExchangeLevel::ShortApdu);
    assert!(f.auto_params_from_atr() && f.auto_activation() && f.auto_voltage());
    assert!(f.auto_clock() && f.auto_baud() && f.auto_pps() && f.wakeup_on_insert_remove());
    assert!(!f.auto_param_negotiation() && !f.clock_stop() && !f.nad_nonzero() && !f.auto_ifsd());
    assert_eq!(f.unknown_bits(), 0);
}

#[test]
fn pinpad_descriptor_decodes_lcd_as_lines_then_characters() {
    let b = ccid_pinpad();
    let d = CcidDescriptor::from_bytes(&b).unwrap();
    let lcd = d.lcd_layout().expect("has an LCD");
    assert_eq!((lcd.lines, lcd.chars_per_line), (2, 16)); // bytes 10 02 -> 0x0210
    assert_eq!((d.max_slot_index(), d.slot_count()), (1, 2));
    assert_eq!(d.max_busy_slots(), 2);
    let v = d.voltage_support();
    assert!(v.v5_0() && v.v3_0() && !v.v1_8());
    assert!(d.pin_support().verification() && d.pin_support().modification());
    assert_eq!(d.features().bits(), 0x0001_008E);
    assert_eq!(d.features().exchange_level(), ExchangeLevel::Tpdu);
}

#[test]
fn iccd_descriptor_uses_bit_0x0800_which_is_unknown_not_invalid() {
    let b = ccid_iccd_bulk();
    let d = CcidDescriptor::from_bytes(&b).unwrap();
    assert_eq!(d.features().bits(), 0x0002_0840);
    assert_eq!(d.features().unknown_bits(), 0x0800);
    assert_eq!(d.features().exchange_level(), ExchangeLevel::ShortApdu);
    assert_eq!((d.default_clock_khz(), d.maximum_clock_khz()), (3580, 3580));
    assert_eq!((d.data_rate_bps(), d.max_data_rate_bps()), (9600, 9600));
}

#[test]
fn exchange_level_is_character_when_no_level_bit_is_set_and_invalid_for_several() {
    assert_eq!(Features(0).exchange_level(), ExchangeLevel::Character);
    assert_eq!(
        Features(Features::LEVEL_TPDU | Features::LEVEL_EXT_APDU).exchange_level(),
        ExchangeLevel::Invalid(0x0005_0000)
    );
    assert_eq!(
        Features(Features::LEVEL_EXT_APDU).exchange_level(),
        ExchangeLevel::ShortAndExtendedApdu
    );
}

#[test]
fn every_field_reads_its_own_bytes_in_a_sentinel_descriptor() {
    // constructed: the design vectors repeat values (zeros, FFh), so a field read from a
    // neighbouring offset would go unnoticed. Here every byte is its own offset plus 0x40.
    let b: Vec<u8> = (0..54u8)
        .map(|i| {
            if i < 2 {
                [0x36, 0x21][usize::from(i)]
            } else {
                i + 0x40
            }
        })
        .collect();
    let le32 = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let d = CcidDescriptor::from_bytes(&b).unwrap();
    assert_eq!(d.bcd_ccid(), 0x4342);
    assert_eq!(d.max_slot_index(), b[4]);
    assert_eq!(d.voltage_support().0, b[5]);
    assert_eq!(d.protocols().0, le32(6));
    assert_eq!(d.default_clock_khz(), le32(10));
    assert_eq!(d.maximum_clock_khz(), le32(14));
    assert_eq!(d.num_clocks_supported(), b[18]);
    assert_eq!(d.data_rate_bps(), le32(19));
    assert_eq!(d.max_data_rate_bps(), le32(23));
    assert_eq!(d.num_data_rates_supported(), b[27]);
    assert_eq!(d.max_ifsd(), le32(28));
    assert_eq!(d.synch_protocols().bits(), le32(32));
    assert_eq!(d.mechanical().0, le32(36));
    assert_eq!(d.features().bits(), le32(40));
    assert_eq!(d.max_message_length(), le32(44));
    assert_eq!(d.class_get_response(), b[48]);
    assert_eq!(d.class_envelope(), b[49]);
    let lcd = d.lcd_layout().unwrap();
    assert_eq!((lcd.chars_per_line, lcd.lines), (b[50], b[51]));
    assert_eq!(d.pin_support().0, b[52]);
    assert_eq!(d.max_busy_slots(), b[53]);
}

// ---- validate ---------------------------------------------------------------------------------

#[test]
fn the_reference_blob_validates_clean_with_full_context() {
    let b = blob();
    let c = Configuration::parse(&b).unwrap();
    let view = c.interfaces().next().unwrap().unwrap();
    let endpoints: Vec<_> = view.endpoints().map(Result::unwrap).collect();
    let ctx = CcidContext {
        config_remote_wakeup: Some(c.header().attributes().remote_wakeup()),
        interface: Some(view.interface),
        endpoints: Some(&endpoints),
        profile: Profile::Ccid,
    };
    let d = view.smart_card().unwrap().unwrap();
    assert_eq!(d.validate(&ctx).count(), 0);
}

#[test]
fn wakeup_bit_with_remote_wakeup_clear_yields_exactly_one_violation() {
    let mut b = blob();
    b[7] = 0x80; // configuration bmAttributes: D5 cleared
    let c = Configuration::parse(&b).unwrap();
    let view = c.interfaces().next().unwrap().unwrap();
    let endpoints: Vec<_> = view.endpoints().map(Result::unwrap).collect();
    let ctx = CcidContext {
        config_remote_wakeup: Some(c.header().attributes().remote_wakeup()),
        interface: Some(view.interface),
        endpoints: Some(&endpoints),
        profile: Profile::Ccid,
    };
    let got: Vec<_> = view.smart_card().unwrap().unwrap().validate(&ctx).collect();
    assert_eq!(got, [CcidViolation::WakeupBitWithoutRemoteWakeup]);
}

#[test]
fn tpdu_level_without_0x02_is_valid() {
    // The pinpad vector declares TPDU level; only APDU levels demand 0x02.
    let got = violations(&ccid_pinpad(), &CcidContext::default());
    assert_eq!(got, []);
}

#[test]
fn iccd_descriptor_is_judged_by_its_own_profile() {
    let b = ccid_iccd_bulk();
    let as_ccid = violations(&b, &CcidContext::default());
    assert_eq!(
        as_ccid,
        [CcidViolation::ApduLevelRequirementsUnmet {
            features: 0x0002_0840
        }]
    );
    let ctx = CcidContext {
        profile: Profile::Iccd,
        ..CcidContext::default()
    };
    assert_eq!(violations(&b, &ctx), []);
}

#[test]
fn feature_rules() {
    let base = ccid_short_apdu();
    let ctx = CcidContext::default();
    // two exchange levels
    let two = with(&base, 40, &0x0003_00BEu32.to_le_bytes());
    assert_eq!(
        violations(&two, &ctx),
        [CcidViolation::MultipleExchangeLevels(0x0003_0000)]
    );
    // 0x40 and 0x80 together
    let both = with(&base, 40, &0x0002_00C2u32.to_le_bytes());
    assert_eq!(
        violations(&both, &ctx),
        [CcidViolation::BothNegotiationAndPps]
    );
    // APDU level without 0x02
    let no02 = with(&base, 40, &0x0002_0080u32.to_le_bytes());
    assert_eq!(
        violations(&no02, &ctx),
        [CcidViolation::ApduLevelRequirementsUnmet {
            features: 0x0002_0080
        }]
    );
    // APDU level without 0x40 or 0x80
    let no4080 = with(&base, 40, &0x0002_0002u32.to_le_bytes());
    assert_eq!(
        violations(&no4080, &ctx),
        [CcidViolation::ApduLevelRequirementsUnmet {
            features: 0x0002_0002
        }]
    );
    // 0x40 alone satisfies the "40 or 80" half.
    let with40 = with(&base, 40, &0x0002_0042u32.to_le_bytes());
    assert_eq!(violations(&with40, &ctx), []);
}

#[test]
fn field_range_rules() {
    let base = ccid_short_apdu();
    let ctx = CcidContext::default();
    assert_eq!(
        violations(&with(&base, 6, &0x0001_0003u32.to_le_bytes()), &ctx),
        [CcidViolation::ProtocolsReservedBits(0x0001_0000)]
    );
    assert_eq!(
        violations(&with(&base, 5, &[0x0F]), &ctx),
        [CcidViolation::VoltageReservedBits(0x08)]
    );
    assert_eq!(
        violations(&with(&base, 32, &[1, 0, 0, 0]), &ctx),
        [CcidViolation::SynchProtocolsNonZero(1)]
    );
    assert_eq!(
        violations(&with(&base, 52, &[4]), &ctx),
        [CcidViolation::PinSupportOutOfRange(4)]
    );
    assert_eq!(
        violations(&with(&base, 53, &[0]), &ctx),
        [CcidViolation::MaxBusySlotsZero]
    );
}

#[test]
fn message_length_rules_depend_on_the_exchange_level() {
    let base = ccid_short_apdu();
    // Extended level: 261+10 .. 65544+10 inclusive.
    let ext = |len: u32| {
        let d = with(&base, 40, &0x0004_00BEu32.to_le_bytes());
        with(&d, 44, &len.to_le_bytes())
    };
    let ctx = CcidContext::default();
    assert_eq!(violations(&ext(271), &ctx), []);
    assert_eq!(violations(&ext(65_554), &ctx), []);
    assert_eq!(
        violations(&ext(270), &ctx),
        [CcidViolation::MaxMessageLengthOutOfRange { value: 270 }]
    );
    assert_eq!(
        violations(&ext(65_555), &ctx),
        [CcidViolation::MaxMessageLengthOutOfRange { value: 65_555 }]
    );
    // Otherwise the floor is the Bulk-OUT wMaxPacketSize (64 in the vectors).
    let raw = [ep_bulk_out(), ep_bulk_in(), ep_int()];
    let endpoints = eps(&raw);
    let ctx = CcidContext {
        endpoints: Some(&endpoints),
        ..CcidContext::default()
    };
    let at = |len: u32| violations(&with(&base, 44, &len.to_le_bytes()), &ctx);
    for value in [32, 63] {
        assert_eq!(
            at(value),
            [CcidViolation::MaxMessageLengthBelowPacketSize {
                value,
                packet_size: 64
            }]
        );
    }
    assert_eq!(at(64), []);
}

#[test]
fn endpoint_rules() {
    let d = ccid_short_apdu();
    let if_bytes = with(&if_ccid(), 4, &[4]);
    let iface = InterfaceDescriptor::from_bytes(&if_bytes).unwrap();
    let only_out = [ep_bulk_out()];
    let out = eps(&only_out);
    let ctx = CcidContext {
        interface: Some(iface),
        endpoints: Some(&out),
        ..CcidContext::default()
    };
    assert_eq!(
        violations(&d, &ctx),
        [
            CcidViolation::EndpointCount(4),
            CcidViolation::MissingBulkIn
        ]
    );
    // Interrupt-IN sharing the Bulk-IN number (0x82).
    let shared = [ep_bulk_out(), ep_bulk_in(), with(&ep_int(), 2, &[0x82])];
    let shared = eps(&shared);
    let ctx = CcidContext {
        endpoints: Some(&shared),
        ..CcidContext::default()
    };
    assert_eq!(
        violations(&d, &ctx),
        [CcidViolation::InterruptSharesBulkInNumber(2)]
    );
    // No Bulk-OUT.
    let in_only = [ep_bulk_in()];
    let in_only = eps(&in_only);
    let ctx = CcidContext {
        endpoints: Some(&in_only),
        ..CcidContext::default()
    };
    assert_eq!(violations(&d, &ctx), [CcidViolation::MissingBulkOut]);
}

// ---- classify ---------------------------------------------------------------------------------

#[test]
fn reference_blob_classifies_as_ccid() {
    let c = classify_blob(&blob()).unwrap();
    assert_eq!(c.kind, SmartCardKind::Ccid);
    assert_eq!(c.confidence, Confidence::Certain);
    assert_ne!(c.reasons, [] as [&str; 0]);
}

#[test]
fn iccd_fingerprint_on_a_bulk_interface_is_a_heuristic_iccd_verdict() {
    let c = classify_blob(&blob_iccd_bulk()).unwrap();
    assert_eq!(c.kind, SmartCardKind::IccdBulk);
    assert_eq!(c.confidence, Confidence::Heuristic);
}

#[test]
fn one_value_off_the_fingerprint_is_ccid() {
    let mut b = blob_iccd_bulk();
    b[18 + 53] = 2; // bMaxCCIDBusySlots
    assert_eq!(classify_blob(&b).unwrap().kind, SmartCardKind::Ccid);
    let mut b = blob_iccd_bulk();
    b[18 + 5] = 0x03; // bVoltageSupport
    assert_eq!(classify_blob(&b).unwrap().kind, SmartCardKind::Ccid);
}

#[test]
fn control_protocols_and_other_combinations() {
    let iface = |ne: u8, class: u8, sub: u8, proto: u8| vec![9, 4, 0, 0, ne, class, sub, proto, 0];
    let kind = |i: Vec<u8>| classify_blob(&assemble(&[&i])).map(|c| c.kind);
    // ICCD version A from the vector shape: 0 endpoints, protocol 1.
    assert_eq!(
        kind(iface(0, 0x0B, 0, 1)),
        Some(SmartCardKind::IccdControlA)
    );
    assert_eq!(
        kind(iface(1, 0x0B, 0, 2)),
        Some(SmartCardKind::IccdControlB)
    );
    assert_eq!(kind(iface(2, 0x0B, 0, 5)), Some(SmartCardKind::Unknown));
    assert_eq!(kind(iface(1, 0x0B, 0, 0)), Some(SmartCardKind::Unknown));
    assert_eq!(kind(iface(2, 0x03, 0, 0)), None);
    assert_eq!(kind(iface(2, 0x0B, 1, 0)), None);
}

#[test]
fn bulk_protocol_without_a_class_descriptor_is_a_heuristic_ccid() {
    let b = assemble(&[&if_ccid(), &ep_bulk_out(), &ep_bulk_in(), &ep_int()]);
    let c = classify_blob(&b).unwrap();
    assert_eq!(
        (c.kind, c.confidence),
        (SmartCardKind::Ccid, Confidence::Heuristic)
    );
}
