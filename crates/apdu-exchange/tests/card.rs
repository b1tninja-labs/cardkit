//! A card's stated capabilities (ISO/IEC 7816-4:2005 §8.1.1.2.7), from the historical bytes, EF.ATR or both,
//! applied to a `Policy`, and ENVELOPE `C3` (§7.6.2) sent through `exchange`.
//!
//! Every byte string here is `constructed`.

mod common;

use apdu_core::{
    Atr, CardCapabilities, ChannelSupport, Command, EfAtr, EnvelopeKind, Historical,
    StatedCapabilities, envelope, set_chaining,
};
use apdu_exchange::{Capabilities, Chaining, Error, Oversize, Policy};
use common::{Mock, Reply, run};

const OK: [u8; 2] = [0x90, 0x00];

fn card(third_table: u8) -> CardCapabilities {
    CardCapabilities { third_table }
}

fn ok() -> Reply {
    Reply::Bytes(OK.to_vec())
}

/// `CLA INS 00 00 Lc data`, with a short Lc.
fn short(cla: u8, ins: u8, data: &[u8]) -> Vec<u8> {
    let mut v = vec![cla, ins, 0, 0, u8::try_from(data.len()).unwrap()];
    v.extend_from_slice(data);
    v
}

/// `CLA INS 00 00 00 Lc1 Lc2 data`.
fn extended(cla: u8, ins: u8, data: &[u8]) -> Vec<u8> {
    let mut v = vec![cla, ins, 0, 0, 0];
    v.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    v.extend_from_slice(data);
    v
}

/// One BER-TLV data object of 300 bytes: tag `53`, length `82 01 28`, 296 value bytes.
fn object() -> Vec<u8> {
    let mut v = vec![0x53, 0x82, 0x01, 0x28];
    v.extend((0..296u16).map(|i| i.to_le_bytes()[0]));
    v
}

fn send(
    caps: Capabilities,
    command: &Command<'_>,
    policy: Policy,
    steps: Vec<(Vec<u8>, Reply)>,
) -> Result<u16, Error<common::MockError>> {
    let mut mock = Mock::new(caps, steps);
    run(&mut mock, command, &policy, 16).map(|(_, status)| status)
}

#[test]
fn the_third_table_is_read_from_the_historical_bytes_of_an_atr() {
    // TS 3B, T0 05 (five historical bytes, T=0 by default), category 80, header 73, tables 00 00 80: chaining,
    // no extended length.
    let atr = Atr::parse(&[0x3B, 0x05, 0x80, 0x73, 0x00, 0x00, 0x80]).unwrap();
    let found = Historical::parse(atr.historical_bytes())
        .unwrap()
        .card_capabilities()
        .unwrap();
    let policy = Policy::DEFAULT.for_card(found);
    assert_eq!(
        policy,
        Policy::DEFAULT
            .with_short_fields_only(true)
            .with_channels(ChannelSupport::BasicOnly)
    );
}

#[test]
fn a_card_stating_all_three_leaves_the_policy_alone() {
    for policy in [
        Policy::DEFAULT,
        Policy::DEFAULT.with_oversize(Oversize::Envelope),
        Policy::DEFAULT.with_chaining(Chaining::Never),
        Policy::DEFAULT.with_short_fields_only(true),
        Policy::DEFAULT.with_channels(ChannelSupport::BasicOnly),
    ] {
        // Chaining, extended fields, channel numbers assigned by the card, five channels.
        assert_eq!(policy.for_card(card(0xD4)), policy);
    }
}

#[test]
fn a_card_without_chaining_is_not_sent_a_chain() {
    let policy = Policy::DEFAULT.for_card(card(0x40));
    assert_eq!(policy.chaining, Chaining::Never);
    assert!(!policy.short_fields_only);
    // With ENVELOPE, which is not command chaining, the rule is left alone.
    let envelope = Policy::DEFAULT.with_oversize(Oversize::Envelope);
    assert_eq!(envelope.for_card(card(0x54)), envelope);
}

#[test]
fn a_card_without_extended_length_gets_short_fields_and_a_chain() {
    let policy = Policy::DEFAULT
        .with_oversize(Oversize::Envelope)
        .for_card(card(0x80));
    assert!(policy.short_fields_only);
    assert_eq!(policy.oversize, Oversize::Chain);
    assert_eq!(policy.chaining, Chaining::WhenNeeded);
    // Neither: nothing can be split.
    let none = Policy::DEFAULT
        .with_oversize(Oversize::Envelope)
        .for_card(card(0x00));
    assert_eq!(none.chaining, Chaining::Never);
}

#[test]
fn short_fields_only_chains_on_an_extended_transport() {
    let data = [0xAB; 300];
    let command = Command::new(0x00, 0xDB, 0, 0).with_data(&data);
    let caps = Capabilities::EXTENDED_APDU;
    let sent = send(
        caps,
        &command,
        Policy::DEFAULT,
        vec![(extended(0x00, 0xDB, &data), ok())],
    );
    assert_eq!(sent, Ok(0x9000));
    let sent = send(
        caps,
        &command,
        Policy::DEFAULT
            .for_card(card(0x80))
            .with_chain_chunk_len(1000),
        vec![
            (short(set_chaining(0x00), 0xDB, &data[..255]), ok()),
            (short(0x00, 0xDB, &data[255..]), ok()),
        ],
    );
    assert_eq!(sent, Ok(0x9000));
}

#[test]
fn a_data_object_that_fits_goes_in_one_envelope_c3() {
    // §7.6.2: CLA, C3, 0000, Lc, the object, no Le.
    let data = [0x53, 0x02, 0xAA, 0xBB];
    let command = envelope(0x00, EnvelopeKind::BerTlv, &data);
    let wire = vec![0x00, 0xC3, 0x00, 0x00, 0x04, 0x53, 0x02, 0xAA, 0xBB];
    assert_eq!(
        send(
            Capabilities::SHORT_APDU,
            &command,
            Policy::DEFAULT,
            vec![(wire, ok())]
        ),
        Ok(0x9000)
    );
}

#[test]
fn a_long_data_object_goes_by_envelope_c3_under_command_chaining() {
    // §5.1.2: odd INS, so the data fields of a chain together are BER-TLV; §5.1.1.1: bit 5 on all but the last.
    let data = object();
    let command = envelope(0x00, EnvelopeKind::BerTlv, &data);
    assert_eq!(
        send(
            Capabilities::SHORT_APDU,
            &command,
            Policy::DEFAULT,
            vec![
                (short(0x10, 0xC3, &data[..255]), ok()),
                (short(0x00, 0xC3, &data[255..]), ok()),
            ],
        ),
        Ok(0x9000)
    );
}

#[test]
fn a_data_object_too_long_for_a_card_without_chaining_is_not_sent() {
    let data = object();
    let command = envelope(0x00, EnvelopeKind::BerTlv, &data);
    assert_eq!(
        send(
            Capabilities::SHORT_APDU,
            &command,
            Policy::DEFAULT.for_card(card(0x00)),
            Vec::new(),
        ),
        Err(Error::ChainingNotAllowed { data_len: 300 })
    );
}

/// EF.ATR with one card capabilities object: tag `47`, three bytes, the third table last.
fn ef_atr_table(third_table: u8) -> Option<CardCapabilities> {
    EfAtr::new(&[0x47, 0x03, 0x00, 0x00, third_table]).card_capabilities()
}

#[test]
fn a_capability_stated_only_in_ef_atr_is_applied() {
    // Historical bytes without a card capabilities object; EF.ATR states chaining and extended fields.
    let stated = StatedCapabilities::from_sources(None, ef_atr_table(0xC0));
    let policy = Policy::DEFAULT.for_stated(stated);
    assert_eq!(policy.chaining, Chaining::WhenNeeded);
    assert!(!policy.short_fields_only);
}

#[test]
fn a_capability_stated_in_either_place_is_stated() {
    // §5.1 and §5.1.1.1: "in the historical bytes ... or in EF.ATR", with no precedence.
    for (historical, ef_atr) in [(0x80, 0x40), (0x40, 0x80), (0x00, 0xC0), (0xC0, 0x00)] {
        let policy = Policy::DEFAULT.for_stated(StatedCapabilities::from_sources(
            Some(card(historical)),
            ef_atr_table(ef_atr),
        ));
        assert_eq!(
            policy.chaining,
            Chaining::WhenNeeded,
            "{historical:02X} {ef_atr:02X}"
        );
        assert!(!policy.short_fields_only, "{historical:02X} {ef_atr:02X}");
    }
}

#[test]
fn places_that_disagree_on_channels_do_not_narrow_them() {
    // Historical: no logical channel. EF.ATR: eight or more. The standard does not say which holds.
    let stated = StatedCapabilities::from_sources(Some(card(0x00)), ef_atr_table(0x17));
    assert_eq!(stated.channels, None);
    let policy = Policy::DEFAULT.for_stated(stated);
    assert_eq!(policy.channels, ChannelSupport::FurtherInterindustry);
    // It does not widen a limit the caller set either.
    let narrow = Policy::DEFAULT.with_channels(ChannelSupport::BasicOnly);
    assert_eq!(
        narrow.for_stated(stated).channels,
        ChannelSupport::BasicOnly
    );
    // Five channels and eight say the same about the class bytes.
    let agreed = StatedCapabilities::from_sources(Some(card(0x14)), ef_atr_table(0x17));
    assert_eq!(agreed.channels, Some(ChannelSupport::FurtherInterindustry));
}

#[test]
fn a_channel_the_card_does_not_offer_is_refused_before_anything_is_sent() {
    // §5.1.1.2: no logical channel, so the basic channel only.
    let basic = Policy::DEFAULT.for_card(card(0xC0));
    // Four channels: Table 2 only, so channel 3 goes and channel 4 does not.
    let four = Policy::DEFAULT.for_card(card(0xD3));
    for (policy, cla, channel) in [(basic, 0x01, 1), (four, 0x40, 4)] {
        let command = Command::new(cla, 0xB0, 0, 0);
        assert_eq!(
            send(Capabilities::SHORT_APDU, &command, policy, Vec::new()),
            Err(Error::LogicalChannelNotAllowed { channel })
        );
    }
    for (policy, cla) in [(basic, 0x00), (basic, 0x80), (four, 0x03)] {
        let command = Command::new(cla, 0xB0, 0, 0);
        let wire = vec![cla, 0xB0, 0, 0];
        assert_eq!(
            send(
                Capabilities::SHORT_APDU,
                &command,
                policy,
                vec![(wire, ok())]
            ),
            Ok(0x9000)
        );
    }
}
