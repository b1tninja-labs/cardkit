//! The card side of PPS (ISO/IEC 7816-3:2006 §9) against the interface-device side of this crate. Every byte is
//! `constructed`: the standard shows no byte values.

use apdu_core::{Atr, AtrGroup, AtrSpec, FiDi, MAX_ATR_LEN, Negotiated, Pps, PpsError};
use apdu_exchange::pps::{PpsEvent, PpsExchange, PpsFailure, PpsStep};
use apdu_exchange::pps_card::{PpsCard, PpsCardError, PpsCardEvent, PpsCardStep, PpsRefusal};

fn atr(spec: &AtrSpec<'_>) -> Vec<u8> {
    let mut out = [0; MAX_ATR_LEN];
    let n = spec.encode_into(&mut out).unwrap();
    out[..n].to_vec()
}

/// An Answer-to-Reset offering T=0 and T=1, with `ta1` and an SPU byte `spu` when given.
fn dual(ta1: Option<u8>, spu: Option<u8>) -> Vec<u8> {
    let mut groups = vec![AtrGroup {
        t: 1,
        ..AtrGroup::default()
    }];
    if spu.is_some() {
        groups.push(AtrGroup {
            t: 15,
            tb: spu,
            ..AtrGroup::default()
        });
    }
    atr(&AtrSpec {
        ta1,
        first_protocol: Some(0),
        groups: &groups,
        ..AtrSpec::DEFAULT
    })
}

/// Feeds `bytes` to the card, all but the last expected to be taken without an answer.
fn feed(card: &mut PpsCard, bytes: &[u8], tx: &mut [u8]) -> PpsCardStep {
    let (last, head) = bytes.split_last().unwrap();
    for &b in head {
        assert_eq!(
            card.step(PpsCardEvent::Character(b), tx),
            Ok(PpsCardStep::Receive)
        );
    }
    card.step(PpsCardEvent::Character(*last), tx).unwrap()
}

/// Runs the host's exchange against the card's. A silent card is a time-out for the host.
fn exchange(host: &mut PpsExchange, card: &mut PpsCard) -> (PpsStep, Option<Negotiated>) {
    let mut request = [0; 6];
    let Ok(PpsStep::Send { len }) = host.step(PpsEvent::Start, &mut request) else {
        panic!("no request");
    };
    let mut response = [0; 6];
    let (sent, negotiated) = match feed(card, &request[..len], &mut response) {
        PpsCardStep::Send { len, negotiated } => (len, Some(negotiated)),
        PpsCardStep::Mute(_) => (0, None),
        step => panic!("{step:?}"),
    };
    let mut last = PpsStep::Receive;
    for &b in &response[..sent] {
        assert_eq!(last, PpsStep::Receive, "the card sent too much");
        last = host.step(PpsEvent::Character(b), &mut []).unwrap();
    }
    if sent == 0 {
        last = host.step(PpsEvent::Timeout, &mut []).unwrap();
    }
    (last, negotiated)
}

#[test]
fn the_host_and_the_card_agree_on_every_request() {
    let ta1s = [
        None,
        Some(0x01),
        Some(0x11),
        Some(0x13),
        Some(0x96),
        Some(0x38),
        Some(0xD9),
    ];
    let (mut sent, mut silent) = (0, 0);
    for ta1 in ta1s {
        let bytes = dual(ta1, None);
        let parsed = Atr::parse(&bytes).unwrap();
        let indicated = parsed.fi_di().unwrap();
        let pps1s = std::iter::once(None).chain((0..=255u8).map(Some));
        for pps1 in pps1s {
            for t in 0..16 {
                let request = Pps::new(t, pps1, None, None).unwrap();
                let mut host = PpsExchange::new(request);
                let mut card = PpsCard::new(&parsed);
                let (step, card_side) = exchange(&mut host, &mut card);
                if t > 1 {
                    assert_eq!(step, PpsStep::Deactivate(PpsFailure::NoResponse));
                    assert_eq!(card_side, None);
                    silent += 1;
                    continue;
                }
                // The card takes PPS1 exactly when the values are within what TA1 indicates.
                let proposed = pps1.and_then(|b| FiDi::from_byte(b).ok()).filter(|p| {
                    p.fi.value() <= indicated.fi.value() && p.di.value() <= indicated.di.value()
                });
                let PpsStep::Proceed(n) = step else {
                    panic!("{ta1:?} {pps1:?} T={t}: {step:?}");
                };
                assert_eq!(Some(n), card_side);
                assert_eq!(n.protocol, t);
                assert_eq!(
                    n.fi_di,
                    proposed.unwrap_or(FiDi::DEFAULT),
                    "{ta1:?} {pps1:?}"
                );
                // What the host would send after checking the ATR is taken whole.
                if pps1.is_some() {
                    assert_eq!(
                        PpsExchange::for_atr(&parsed, request).is_ok(),
                        proposed.is_some()
                    );
                }
                sent += 1;
            }
        }
    }
    assert_eq!((sent, silent), (7 * 257 * 2, 7 * 257 * 14));
}

#[test]
fn pps1_in_range_is_echoed_and_one_beyond_is_left_out() {
    let bytes = dual(Some(0x13), None);
    let parsed = Atr::parse(&bytes).unwrap();
    for (request, want) in [
        // constructed: D = 4 is TA1's own; D = 8 is beyond it, so PPS1 goes and T=1 stays.
        (&[0xFF, 0x11, 0x13, 0xFD][..], &[0xFF, 0x11, 0x13, 0xFD][..]),
        (&[0xFF, 0x11, 0x14, 0xFA], &[0xFF, 0x01, 0xFE]),
        (&[0xFF, 0x00, 0xFF], &[0xFF, 0x00, 0xFF]),
    ] {
        let mut card = PpsCard::new(&parsed);
        let mut tx = [0; 6];
        let PpsCardStep::Send { len, .. } = feed(&mut card, request, &mut tx) else {
            panic!("{request:02X?}");
        };
        assert_eq!(&tx[..len], want, "{request:02X?}");
    }
}

#[test]
fn pps2_is_echoed_only_when_it_is_the_cards_spu_byte_and_pps3_never() {
    for (spu, pps2, echoed) in [
        (Some(0x81), 0x81, Some(0x81)),
        (Some(0x81), 0x82, None),
        (Some(0x81), 0x00, None),
        (Some(0x00), 0x00, None),
        (None, 0x81, None),
    ] {
        let bytes = dual(None, spu);
        let parsed = Atr::parse(&bytes).unwrap();
        let mut host = PpsExchange::new(Pps::new(1, None, Some(pps2), Some(0x55)).unwrap());
        let (step, _) = exchange(&mut host, &mut PpsCard::new(&parsed));
        let PpsStep::Proceed(n) = step else {
            panic!("{step:?}");
        };
        assert_eq!((n.pps2, n.pps3), (echoed, None), "{spu:?} {pps2:02X}");
    }
}

#[test]
fn an_erroneous_request_is_not_answered_and_the_card_stays_silent() {
    let bytes = dual(None, None);
    let parsed = Atr::parse(&bytes).unwrap();
    let cases: [(&[u8], PpsRefusal); 3] = [
        (
            &[0xFF, 0x00, 0xFE],
            PpsRefusal::Malformed(PpsError::BadCheck),
        ),
        (&[0xFF, 0x80], PpsRefusal::Malformed(PpsError::ReservedBit)),
        (&[0xFF, 0x02, 0xFD], PpsRefusal::NotOffered { t: 2 }),
    ];
    for (request, why) in cases {
        let mut card = PpsCard::new(&parsed);
        let mut tx = [0xEE; 6];
        assert_eq!(feed(&mut card, request, &mut tx), PpsCardStep::Mute(why));
        // A good request afterwards is not answered either.
        for b in [0xFF, 0x00, 0xFF] {
            assert_eq!(
                card.step(PpsCardEvent::Character(b), &mut tx),
                Ok(PpsCardStep::Mute(why))
            );
        }
        assert_eq!(tx, [0xEE; 6]);
    }
}

/// T=15 is in the set of types an Answer-to-Reset indicates and is still not a protocol.
#[test]
fn t15_is_not_a_protocol_to_accept() {
    let bytes = dual(None, Some(0x81));
    let parsed = Atr::parse(&bytes).unwrap();
    assert!(parsed.protocols().contains(15));
    let mut card = PpsCard::new(&parsed);
    assert_eq!(
        feed(&mut card, &[0xFF, 0x0F, 0xF0], &mut [0; 6]),
        PpsCardStep::Mute(PpsRefusal::NotOffered { t: 15 })
    );
}

#[test]
fn a_broken_character_or_a_stalled_request_is_not_answered() {
    let bytes = dual(None, None);
    let parsed = Atr::parse(&bytes).unwrap();
    let mut card = PpsCard::new(&parsed);
    assert_eq!(
        card.step(PpsCardEvent::Character(0xFF), &mut []),
        Ok(PpsCardStep::Receive)
    );
    assert_eq!(
        card.step(PpsCardEvent::Corrupt, &mut []),
        Ok(PpsCardStep::Mute(PpsRefusal::Corrupt))
    );
    let mut card = PpsCard::new(&parsed);
    // Nothing has arrived yet: no request whose WT could run out.
    assert_eq!(
        card.step(PpsCardEvent::Timeout, &mut []),
        Ok(PpsCardStep::Receive)
    );
    assert_eq!(
        card.step(PpsCardEvent::Character(0xFF), &mut []),
        Ok(PpsCardStep::Receive)
    );
    assert_eq!(
        card.step(PpsCardEvent::Timeout, &mut []),
        Ok(PpsCardStep::Mute(PpsRefusal::Timeout))
    );
}

#[test]
fn a_first_character_that_is_not_ppss_starts_the_protocol() {
    let t1 = atr(&AtrSpec {
        first_protocol: Some(1),
        ..AtrSpec::DEFAULT
    });
    for (bytes, protocol) in [(dual(None, None), 0), (t1, 1)] {
        let parsed = Atr::parse(&bytes).unwrap();
        let mut card = PpsCard::new(&parsed);
        assert_eq!(
            card.step(PpsCardEvent::Character(0x00), &mut []),
            Ok(PpsCardStep::NotPps { protocol })
        );
        assert_eq!(
            card.step(PpsCardEvent::Character(0xFF), &mut []),
            Err(PpsCardError::Ended)
        );
    }
}

#[test]
fn a_card_in_specific_mode_has_no_pps_exchange() {
    // constructed: T=0 offered first, T=1 too, and TA2 81, specific mode T=1.
    let bytes = atr(&AtrSpec {
        first_protocol: Some(0),
        ta2: Some(0x81),
        groups: &[AtrGroup {
            t: 1,
            ..AtrGroup::default()
        }],
        ..AtrSpec::DEFAULT
    });
    let parsed = Atr::parse(&bytes).unwrap();
    let mut card = PpsCard::new(&parsed);
    assert_eq!(
        card.step(PpsCardEvent::Character(0xFF), &mut []),
        Ok(PpsCardStep::NotPps { protocol: 1 })
    );
}

/// A T=1 card whose first block's NAD is damaged has to answer R(0) (7816-3 §11.6.3.2 rule 7.5), and a card in
/// specific mode has no PPS: a first character in error goes to the protocol.
#[test]
fn a_first_character_in_error_goes_to_the_protocol() {
    let t1 = atr(&AtrSpec {
        first_protocol: Some(1),
        ..AtrSpec::DEFAULT
    });
    // constructed: T=0 offered, specific mode T=1.
    let specific = atr(&AtrSpec {
        first_protocol: Some(0),
        ta2: Some(0x01),
        ..AtrSpec::DEFAULT
    });
    for (bytes, protocol) in [(t1, 1), (specific, 1), (dual(None, None), 0)] {
        let parsed = Atr::parse(&bytes).unwrap();
        let mut card = PpsCard::new(&parsed);
        assert_eq!(
            card.step(PpsCardEvent::Corrupt, &mut []),
            Ok(PpsCardStep::NotPps { protocol })
        );
        assert_eq!(
            card.step(PpsCardEvent::Character(0x00), &mut []),
            Err(PpsCardError::Ended)
        );
    }
}

/// The writer refuses it; a card's bytes written by hand may hold it.
#[test]
fn a_ta2_naming_t15_starts_the_first_offered_protocol() {
    // constructed by hand: TD1 11 (TA2 follows, T=1), TA2 0F, TCK.
    let bytes = [0x3B, 0x80, 0x11, 0x0F, 0x80 ^ 0x11 ^ 0x0F];
    let parsed = Atr::parse(&bytes).unwrap();
    assert_eq!(parsed.specific_mode().map(|m| m.protocol), Some(15));
    let mut card = PpsCard::new(&parsed);
    assert_eq!(
        card.step(PpsCardEvent::Character(0xFF), &mut []),
        Ok(PpsCardStep::NotPps { protocol: 1 })
    );
}

/// `PPS2` is judged against the first `TB` for T=15 and no other `TB`.
#[test]
fn the_spu_byte_is_the_first_tb_for_t15() {
    let group = |t, tb| AtrGroup {
        t,
        tb,
        ..AtrGroup::default()
    };
    let written = |groups: &[AtrGroup]| {
        atr(&AtrSpec {
            first_protocol: Some(1),
            groups,
            ..AtrSpec::DEFAULT
        })
    };
    // constructed by hand, the writer refuses a second TB for T=15: TD1 81, TD2 AF (TB3 and TD3, T=15), TB3 81,
    // TD3 2F (TB4, T=15), TB4 82, TCK.
    let two = {
        let mut v = vec![0x3B, 0x80, 0x81, 0xAF, 0x81, 0x2F, 0x82];
        v.push(v[1..].iter().fold(0, |a, b| a ^ b));
        v
    };
    for (bytes, pps2, echoed) in [
        // A TB of T=1 is not the SPU byte.
        (written(&[group(1, Some(0x81))]), 0x81, None),
        (
            written(&[group(1, Some(0x45)), group(15, Some(0x81))]),
            0x81,
            Some(0x81),
        ),
        (two.clone(), 0x81, Some(0x81)),
        (two, 0x82, None),
    ] {
        let parsed = Atr::parse(&bytes).unwrap();
        let mut host = PpsExchange::new(Pps::new(1, None, Some(pps2), None).unwrap());
        let (step, _) = exchange(&mut host, &mut PpsCard::new(&parsed));
        let PpsStep::Proceed(n) = step else {
            panic!("{bytes:02X?}: {step:?}");
        };
        assert_eq!(n.pps2, echoed, "{bytes:02X?} {pps2:02X}");
    }
}

#[test]
fn a_reserved_ta1_acknowledges_no_pps1() {
    // constructed by hand, the writer refuses it: TA1 71, Fi reserved.
    let parsed = Atr::parse(&[0x3B, 0x10, 0x71]).unwrap();
    let mut card = PpsCard::new(&parsed);
    let mut tx = [0; 6];
    let PpsCardStep::Send { len, .. } = feed(&mut card, &[0xFF, 0x10, 0x11, 0xFE], &mut tx) else {
        panic!("no response");
    };
    assert_eq!(&tx[..len], [0xFF, 0x00, 0xFF]);
}

#[test]
fn a_short_transmit_buffer_is_refused_and_the_last_character_can_be_given_again() {
    let bytes = dual(None, None);
    let parsed = Atr::parse(&bytes).unwrap();
    let mut card = PpsCard::new(&parsed);
    let mut tx = [0xEE; 2];
    for b in [0xFF, 0x01] {
        card.step(PpsCardEvent::Character(b), &mut tx).unwrap();
    }
    assert_eq!(
        card.step(PpsCardEvent::Character(0xFE), &mut tx),
        Err(PpsCardError::BufferTooSmall {
            needed: 3,
            available: 2
        })
    );
    assert_eq!(tx, [0xEE; 2]);
    let mut tx = [0; 3];
    assert!(matches!(
        card.step(PpsCardEvent::Character(0xFE), &mut tx),
        Ok(PpsCardStep::Send { len: 3, .. })
    ));
    assert_eq!(tx, [0xFF, 0x01, 0xFE]);
    assert_eq!(
        card.step(PpsCardEvent::Character(0x00), &mut tx),
        Err(PpsCardError::Ended)
    );
}

/// Random character streams: nothing panics, and whatever is sent is a PPS frame that answers the request
/// received.
#[test]
fn arbitrary_characters_get_a_valid_response_or_none() {
    let bytes = dual(Some(0x96), Some(0x81));
    let parsed = Atr::parse(&bytes).unwrap();
    let mut x = 0x7816_0009_u64;
    let mut answered = 0;
    for _ in 0..100_000 {
        let mut card = PpsCard::new(&parsed);
        let mut seen = Vec::new();
        let mut tx = [0; 6];
        for i in 0..8 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let [mut b, choose, ..] = x.to_le_bytes();
            if i == 0 {
                b = 0xFF;
            } else if i == 1 {
                b &= 0x71;
            } else if choose % 2 == 0 {
                // Make PCK right often enough to be answered.
                b = seen.iter().fold(0, |a, b| a ^ b);
            }
            seen.push(b);
            match card.step(PpsCardEvent::Character(b), &mut tx).unwrap() {
                PpsCardStep::Receive => {}
                PpsCardStep::Send { len, .. } => {
                    let request = Pps::parse(&seen).unwrap();
                    let response = Pps::parse(&tx[..len]).unwrap();
                    request.accepts(&response).unwrap();
                    answered += 1;
                    break;
                }
                PpsCardStep::Mute(_) => break,
                step @ PpsCardStep::NotPps { .. } => panic!("{step:?}"),
            }
        }
    }
    assert!(answered > 1_000, "{answered}");
}
