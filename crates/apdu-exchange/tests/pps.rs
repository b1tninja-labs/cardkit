//! The PPS exchange of ISO/IEC 7816-3:2006 §9 as the interface device runs it, sans-IO.
//!
//! The standard shows no byte values for PPS, so every frame here is `constructed`: the last byte of each is the
//! exclusive-or of the others (§9.2), written out by hand.

use apdu_core::{Atr, ExchangeError, FiDi, FiDiError, Pps, PpsError};
use apdu_exchange::pps::{
    PpsEvent, PpsExchange, PpsExchangeError, PpsFailure, PpsStep, pps_waiting_time,
};

/// T=1 with PPS1 = 96: PPS0 = 11, PCK = FF ^ 11 ^ 96 = 78.
const REQUEST: [u8; 4] = [0xFF, 0x11, 0x96, 0x78];

fn request() -> Pps {
    Pps::request(1, Some(FiDi::from_byte(0x96).unwrap()), None).unwrap()
}

fn started(pps: Pps) -> PpsExchange {
    let mut x = PpsExchange::new(pps);
    let mut tx = [0; 6];
    x.step(PpsEvent::Start, &mut tx).unwrap();
    x
}

/// Feeds the characters; every one but the last must ask for another.
fn answer(x: &mut PpsExchange, bytes: &[u8]) -> PpsStep {
    let (last, first) = bytes.split_last().unwrap();
    for &b in first {
        assert_eq!(
            x.step(PpsEvent::Character(b), &mut []),
            Ok(PpsStep::Receive)
        );
    }
    x.step(PpsEvent::Character(*last), &mut []).unwrap()
}

#[test]
fn start_sends_the_request_frame() {
    let mut x = PpsExchange::new(request());
    let mut tx = [0; 6];
    assert_eq!(
        x.step(PpsEvent::Start, &mut tx),
        Ok(PpsStep::Send { len: 4 })
    );
    assert_eq!(tx[..4], REQUEST);
}

#[test]
fn an_echoed_request_lets_the_interface_device_proceed_with_the_negotiated_values() {
    // §9.3: the most common case. The device is told the protocol and Fn, Dn.
    let step = answer(&mut started(request()), &REQUEST);
    let PpsStep::Proceed(n) = step else {
        panic!("{step:?}")
    };
    assert_eq!(n.protocol, 1);
    assert_eq!(n.fi_di.to_byte(), 0x96);
}

#[test]
fn a_response_without_pps1_proceeds_with_the_defaults() {
    // §9.3: bit 5 clear, so Fd and Dd. PPS0 = 01, PCK = FE.
    let step = answer(&mut started(request()), &[0xFF, 0x01, 0xFE]);
    let PpsStep::Proceed(n) = step else {
        panic!("{step:?}")
    };
    assert_eq!(n.fi_di, FiDi::DEFAULT);
}

#[test]
fn the_length_of_the_response_is_taken_from_its_pps0() {
    // §9.2: bits 5 to 7 announce PPS1 to PPS3. A request with all three takes six characters.
    let p = Pps::new(0, Some(0x11), Some(0x00), Some(0x5A)).unwrap();
    let frame = [0xFF, 0x70, 0x11, 0x00, 0x5A, 0xC4];
    assert!(matches!(
        answer(&mut started(p), &frame),
        PpsStep::Proceed(_)
    ));
}

#[test]
fn silence_past_the_waiting_time_deactivates() {
    // §9.1: overrun of WT. Before the first character and inside the response.
    let mut x = started(request());
    assert_eq!(
        x.step(PpsEvent::Timeout, &mut []),
        Ok(PpsStep::Deactivate(PpsFailure::NoResponse))
    );
    let mut x = started(request());
    x.step(PpsEvent::Character(0xFF), &mut []).unwrap();
    assert_eq!(
        x.step(PpsEvent::Timeout, &mut []),
        Ok(PpsStep::Deactivate(PpsFailure::NoResponse))
    );
}

#[test]
fn a_character_that_cannot_be_read_deactivates() {
    let mut x = started(request());
    assert_eq!(
        x.step(PpsEvent::Corrupt, &mut []),
        Ok(PpsStep::Deactivate(PpsFailure::Corrupt))
    );
}

#[test]
fn an_erroneous_response_deactivates_as_soon_as_it_is_known() {
    // §9.2: PPSS is FF, bit 8 of PPS0 is 0, the exclusive-or of the frame is 00.
    let erroneous = |e| PpsStep::Deactivate(PpsFailure::Erroneous(e));
    assert_eq!(
        answer(&mut started(request()), &[0x3B]),
        erroneous(PpsError::BadPpss { ppss: 0x3B })
    );
    assert_eq!(
        answer(&mut started(request()), &[0xFF, 0x91]),
        erroneous(PpsError::ReservedBit)
    );
    assert_eq!(
        answer(&mut started(request()), &[0xFF, 0x11, 0x96, 0x79]),
        erroneous(PpsError::BadCheck)
    );
}

#[test]
fn an_unsuccessful_exchange_deactivates() {
    // §9.3: another type (PPS0 = 10, PCK = 79), and another PPS1 (95, PCK = 7B).
    assert_eq!(
        answer(&mut started(request()), &[0xFF, 0x10, 0x96, 0x79]),
        PpsStep::Deactivate(PpsFailure::Unsuccessful(ExchangeError::TypeDiffers))
    );
    assert_eq!(
        answer(&mut started(request()), &[0xFF, 0x11, 0x95, 0x7B]),
        PpsStep::Deactivate(PpsFailure::Unsuccessful(ExchangeError::ByteChanged {
            which: 1
        }))
    );
}

#[test]
fn an_ended_exchange_takes_nothing_more() {
    let mut x = started(request());
    x.step(PpsEvent::Timeout, &mut []).unwrap();
    for event in [
        PpsEvent::Start,
        PpsEvent::Character(0xFF),
        PpsEvent::Timeout,
        PpsEvent::Corrupt,
    ] {
        assert_eq!(
            x.step(event, &mut [0; 6]),
            Err(PpsExchangeError::NoExchange)
        );
    }
}

#[test]
fn events_out_of_order_are_refused() {
    let mut x = PpsExchange::new(request());
    assert_eq!(
        x.step(PpsEvent::Character(0xFF), &mut []),
        Err(PpsExchangeError::NoExchange)
    );
    x.step(PpsEvent::Start, &mut [0; 6]).unwrap();
    assert_eq!(
        x.step(PpsEvent::Start, &mut [0; 6]),
        Err(PpsExchangeError::Busy)
    );
}

#[test]
fn a_short_transmit_buffer_is_refused_and_the_exchange_can_still_start() {
    let mut x = PpsExchange::new(request());
    assert_eq!(
        x.step(PpsEvent::Start, &mut [0; 3]),
        Err(PpsExchangeError::BufferTooSmall {
            needed: 4,
            available: 3
        })
    );
    assert_eq!(
        x.step(PpsEvent::Start, &mut [0; 4]),
        Ok(PpsStep::Send { len: 4 })
    );
}

#[test]
fn a_card_in_specific_mode_gets_no_pps() {
    // §6.3.1: TA2 present is specific mode. constructed ATRs: TS 3B, T0 80 (TD1 follows), TD1 10 (TA2 follows,
    // T=0), TA2 00 or 01. Only T=0 is indicated, so there is no TCK.
    let specific = Atr::parse(&[0x3B, 0x80, 0x10, 0x01]).unwrap();
    assert_eq!(
        PpsExchange::for_atr(&specific, request()).err(),
        Some(PpsExchangeError::SpecificMode)
    );
    let negotiable = Atr::parse(&T0_AND_T1).unwrap();
    assert!(PpsExchange::for_atr(&negotiable, request()).is_ok());
}

/// constructed: TS 3B, T0 90 (TA1, TD1), TA1 96 (Fi 512, Di 32), TD1 80 (T=0, TD2 follows), TD2 01 (T=1), TCK 87.
const T0_AND_T1: [u8; 6] = [0x3B, 0x90, 0x96, 0x80, 0x01, 0x87];

/// What `for_atr` says to a request for `t` with `pps1`.
fn proposed(atr: &[u8], t: u8, pps1: Option<u8>) -> Option<PpsExchangeError> {
    let atr = Atr::parse(atr).unwrap();
    PpsExchange::for_atr(&atr, Pps::new(t, pps1, None, None).unwrap()).err()
}

#[test]
fn a_protocol_the_card_does_not_offer_is_not_proposed() {
    // §8.2.3: without TD1 the only offer is T=0. constructed: 3B 00.
    let not_offered = |t| Some(PpsExchangeError::NotOffered { t });
    assert_eq!(proposed(&[0x3B, 0x00], 0, None), None);
    assert_eq!(proposed(&[0x3B, 0x00], 1, None), not_offered(1));
    // constructed: TD1 01 offers T=1 alone; TCK = 80 ^ 01 = 81.
    assert_eq!(proposed(&[0x3B, 0x80, 0x01, 0x81], 1, None), None);
    assert_eq!(proposed(&[0x3B, 0x80, 0x01, 0x81], 0, None), not_offered(0));
    assert_eq!(proposed(&T0_AND_T1, 0, None), None);
    assert_eq!(proposed(&T0_AND_T1, 1, None), None);
    assert_eq!(proposed(&T0_AND_T1, 2, None), not_offered(2));
}

#[test]
fn t15_is_not_a_protocol_to_propose() {
    // §8.2.3: T=15 only qualifies global interface bytes. constructed: TD1 80, TD2 0F, TCK 0F.
    let atr = [0x3B, 0x80, 0x80, 0x0F, 0x0F];
    assert_eq!(
        proposed(&atr, 15, None),
        Some(PpsExchangeError::NotOffered { t: 15 })
    );
}

#[test]
fn pps1_lies_within_the_values_of_ta1() {
    // §9.2: F from Fd to Fi and D from Dd to Di. TA1 96 is Fi 512, Di 32.
    let out = |pps1| {
        Some(PpsExchangeError::Pps1OutOfRange {
            pps1,
            indicated: 0x96,
        })
    };
    for pps1 in [0x96, 0x11, 0x94] {
        assert_eq!(proposed(&T0_AND_T1, 1, Some(pps1)), None, "{pps1:02X}");
    }
    // D 64; F 1024.
    assert_eq!(proposed(&T0_AND_T1, 1, Some(0x97)), out(0x97));
    assert_eq!(proposed(&T0_AND_T1, 1, Some(0xB6)), out(0xB6));
}

#[test]
fn the_pps1_range_is_over_values_not_codes() {
    // Tables 7 and 8: code 3 is F = 744, code 9 is F = 512; code 8 is D = 12, code 6 is D = 32.
    // F = 744 has the lower code and is above Fi = 512.
    assert_eq!(
        proposed(&T0_AND_T1, 1, Some(0x36)),
        Some(PpsExchangeError::Pps1OutOfRange {
            pps1: 0x36,
            indicated: 0x96
        })
    );
    // D = 12 has the higher code and is below Di = 32.
    assert_eq!(proposed(&T0_AND_T1, 1, Some(0x98)), None);
    // F = 512 is below Fi = 744 (TA1 36) although its code is higher. constructed: TCK 27.
    let ta1_36 = [0x3B, 0x90, 0x36, 0x80, 0x01, 0x27];
    assert_eq!(proposed(&ta1_36, 1, Some(0x96)), None);
}

#[test]
fn without_ta1_only_fd_and_dd_can_be_proposed() {
    // §8.3: the defaults Fi = 372, Di = 1. Codes 0 and 1 are both F = 372.
    let atr = [0x3B, 0x00];
    assert_eq!(proposed(&atr, 0, Some(0x11)), None);
    assert_eq!(proposed(&atr, 0, Some(0x01)), None);
    for pps1 in [0x12, 0x21] {
        assert_eq!(
            proposed(&atr, 0, Some(pps1)),
            Some(PpsExchangeError::Pps1OutOfRange {
                pps1,
                indicated: 0x11
            })
        );
    }
}

#[test]
fn a_reserved_pps1_or_ta1_is_not_proposed() {
    // §8.3: Fi code 8 is RFU. constructed: TA1 81, no TD1, so T=0 and no TCK.
    let fi = FiDiError::ReservedFi { bits: 8 };
    assert_eq!(
        proposed(&T0_AND_T1, 1, Some(0x81)),
        Some(PpsExchangeError::Pps1(fi))
    );
    let reserved_ta1 = [0x3B, 0x10, 0x81];
    assert_eq!(
        proposed(&reserved_ta1, 0, Some(0x11)),
        Some(PpsExchangeError::Ta1(fi))
    );
    // Without PPS1 there is no range to check.
    assert_eq!(proposed(&reserved_ta1, 0, None), None);
}

#[test]
fn the_waiting_time_is_9600_etu_at_the_default_parameters() {
    // §9.1: WT = 9 600 etu; §6.3.1: the default Fd = 372 and Dd = 1 apply until the exchange succeeds.
    assert_eq!(pps_waiting_time().floor(), 9600 * 372);
}
