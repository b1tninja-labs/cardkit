//! Answer-to-Reset structure, ISO/IEC 7816-3:2006 §8. Every byte string here is `constructed` from the field
//! rules of §8.2 and §8.3; none comes from the standard (it prints none) or from a card.

use apdu_core::{Atr, AtrError, ClockStop, MAX_ATR_LEN, TS_DIRECT, TS_INVERSE};

#[test]
fn t0_alone_is_t0_by_default_with_no_check_byte() {
    // constructed
    let atr = Atr::parse(&[0x3B, 0x00]).unwrap();
    assert_eq!(atr.ts(), TS_DIRECT);
    assert_eq!(atr.groups(), []);
    assert!(atr.protocols().contains(0));
    assert!(!atr.protocols().contains(1));
    assert_eq!(atr.first_protocol(), 0);
    assert_eq!(atr.tck(), None);
    assert_eq!(atr.historical_bytes(), &[] as &[u8]);
    assert_eq!(atr.extra_guard_time(), 0);
    assert_eq!(atr.clock_stop(), ClockStop::NotSupported);
    let a = atr.classes().unwrap();
    assert!(a.a && !a.b && !a.c);
}

#[test]
fn the_inverse_convention_byte_is_accepted() {
    // constructed
    assert_eq!(Atr::parse(&[0x3F, 0x00]).unwrap().ts(), TS_INVERSE);
}

#[test]
fn k_historical_bytes_follow_the_interface_bytes() {
    // constructed: T0 = 02, K = 2
    let atr = Atr::parse(&[0x3B, 0x02, 0xAA, 0xBB]).unwrap();
    assert_eq!(atr.historical_bytes(), &[0xAA, 0xBB]);
}

#[test]
fn ta1_and_tc1_are_read_in_order_and_ta1_stays_raw() {
    // constructed: T0 = 51 -> Y1 = 0101 (TA1, TC1), K = 1
    let atr = Atr::parse(&[0x3B, 0x51, 0x96, 0x07, 0x41]).unwrap();
    assert_eq!(atr.ta1(), Some(0x96));
    assert_eq!(atr.extra_guard_time(), 7);
    assert_eq!(atr.historical_bytes(), &[0x41]);
    assert_eq!(atr.groups()[0].tb, None);
}

#[test]
fn t1_offered_after_t0_needs_tck_and_the_t1_bytes_are_group_three() {
    // constructed: T0 91 (TA1, TD1; K=1); TD1 80 (TD2 follows, T=0); TD2 31 (TA3, TB3 follow, T=1);
    // TA3 45, TB3 15; historical AA; TCK = 91^11^80^31^45^15^AA = CB
    let bytes = [0x3B, 0x91, 0x11, 0x80, 0x31, 0x45, 0x15, 0xAA, 0xCB];
    let atr = Atr::parse(&bytes).unwrap();
    assert!(atr.protocols().contains(0) && atr.protocols().contains(1));
    assert!(!atr.protocols().contains(15));
    assert_eq!(atr.first_protocol(), 0);
    assert_eq!(atr.tck(), Some(0xCB));
    let t1 = atr.protocol_bytes(1, 0).unwrap();
    assert_eq!((t1.ta, t1.tb, t1.tc), (Some(0x45), Some(0x15), None));
    assert_eq!(atr.protocol_bytes(1, 1), None);
    assert_eq!(atr.protocol_bytes(0, 0), None);
    assert_eq!(atr.group_type(2), Some(1));
    assert_eq!(atr.historical_bytes(), &[0xAA]);
}

#[test]
fn t1_alone_in_td1_is_the_first_protocol_and_needs_tck() {
    // constructed: T0 80, TD1 01 (T=1), TCK = 80^01 = 81
    let atr = Atr::parse(&[0x3B, 0x80, 0x01, 0x81]).unwrap();
    assert_eq!(atr.first_protocol(), 1);
    assert!(atr.protocols().contains(1) && !atr.protocols().contains(0));
}

#[test]
fn ta2_decodes_mode_change_implicit_parameters_and_type() {
    // constructed: T0 90 (TA1, TD1), TA1 11, TD1 10 (TA2 follows, T=0), TA2 80
    let atr = Atr::parse(&[0x3B, 0x90, 0x11, 0x10, 0x80]).unwrap();
    let m = atr.specific_mode().unwrap();
    assert!(!m.can_change_mode, "bit 8 set means unable to change");
    assert!(!m.implicit_parameters);
    assert_eq!(m.protocol, 0);
    // TA2 = 11: capable of change (bit 8 clear), implicit values (bit 5 set), T=1
    let atr = Atr::parse(&[0x3B, 0x90, 0x11, 0x10, 0x11]).unwrap();
    let m = atr.specific_mode().unwrap();
    assert!(m.can_change_mode && m.implicit_parameters);
    assert_eq!(m.protocol, 1);
    // no TA2 at all
    assert_eq!(Atr::parse(&[0x3B, 0x00]).unwrap().specific_mode(), None);
}

#[test]
fn the_first_ta_for_t15_gives_clock_stop_and_classes() {
    // constructed: T0 80, TD1 81 (T=1), TD2 1F (TA3 follows, T=15), TA3 03, TCK 1D
    let atr = Atr::parse(&[0x3B, 0x80, 0x81, 0x1F, 0x03, 0x1D]).unwrap();
    assert!(atr.protocols().contains(15));
    assert_eq!(atr.clock_stop(), ClockStop::NotSupported);
    let c = atr.classes().unwrap();
    assert!(c.a && c.b && !c.c);
    // TA3 C3: X = 11 (no preference), Y = 000011; TCK DD
    let atr = Atr::parse(&[0x3B, 0x80, 0x81, 0x1F, 0xC3, 0xDD]).unwrap();
    assert_eq!(atr.clock_stop(), ClockStop::NoPreference);
    assert_eq!(atr.type_15_bytes().unwrap().ta, Some(0xC3));
    // the four values of Table 9 and the reserved class values
    for (ta, x) in [
        (0x01, ClockStop::NotSupported),
        (0x41, ClockStop::StateL),
        (0x81, ClockStop::StateH),
        (0xC1, ClockStop::NoPreference),
    ] {
        let tck = 0x80 ^ 0x81 ^ 0x1F ^ ta;
        assert_eq!(
            Atr::parse(&[0x3B, 0x80, 0x81, 0x1F, ta, tck])
                .unwrap()
                .clock_stop(),
            x
        );
    }
    let tck = 0x80 ^ 0x81 ^ 0x1F ^ 0x08;
    let bytes = [0x3B, 0x80, 0x81, 0x1F, 0x08, tck];
    let reserved = Atr::parse(&bytes).unwrap();
    assert_eq!(reserved.classes(), None);
}

#[test]
fn a_t15_group_is_not_reported_as_t1_bytes() {
    let atr = Atr::parse(&[0x3B, 0x80, 0x81, 0x1F, 0x03, 0x1D]).unwrap();
    assert_eq!(atr.protocol_bytes(15, 0), None);
    assert_eq!(atr.protocol_bytes(1, 0), None);
}

#[test]
fn the_longest_atr_parses_with_all_thirty_one_groups() {
    // constructed: TS, T0 80, thirty TD bytes 80 (T=0, another TD follows), a last TD 00: 33 bytes, T=0 only
    let mut bytes = [0x80u8; MAX_ATR_LEN];
    bytes[0] = 0x3B;
    bytes[MAX_ATR_LEN - 1] = 0x00;
    let atr = Atr::parse(&bytes).unwrap();
    assert_eq!(atr.groups().len(), 31);
    assert_eq!(atr.tck(), None);
}

#[test]
fn one_byte_more_than_the_longest_is_too_long() {
    let bytes = [0x3Bu8; MAX_ATR_LEN + 1];
    assert_eq!(
        Atr::parse(&bytes),
        Err(AtrError::TooLong {
            len: MAX_ATR_LEN + 1
        })
    );
}

#[test]
fn malformed_strings_are_each_their_own_error() {
    assert_eq!(Atr::parse(&[]), Err(AtrError::TooShort));
    assert_eq!(Atr::parse(&[0x3B]), Err(AtrError::TooShort));
    assert_eq!(
        Atr::parse(&[0x3C, 0x00]),
        Err(AtrError::BadInitialByte { ts: 0x3C })
    );
    // T0 announces TA1, absent
    assert_eq!(Atr::parse(&[0x3B, 0x10]), Err(AtrError::Truncated));
    // K = 2 with one historical byte
    assert_eq!(Atr::parse(&[0x3B, 0x02, 0xAA]), Err(AtrError::Truncated));
    // T=0 only and a byte left over
    assert_eq!(
        Atr::parse(&[0x3B, 0x00, 0x00]),
        Err(AtrError::TrailingBytes)
    );
    // T=1 offered, no TCK
    assert_eq!(Atr::parse(&[0x3B, 0x80, 0x01]), Err(AtrError::MissingCheck));
    // a second byte after TCK
    assert_eq!(
        Atr::parse(&[0x3B, 0x80, 0x01, 0x81, 0x00]),
        Err(AtrError::TrailingBytes)
    );
    // TCK off by one
    assert_eq!(
        Atr::parse(&[0x3B, 0x80, 0x01, 0x80]),
        Err(AtrError::BadCheck)
    );
    // TD1 = 0F: T=15 first
    assert_eq!(
        Atr::parse(&[0x3B, 0x80, 0x0F, 0x8F]),
        Err(AtrError::Type15InTd1)
    );
    // TD1 type 1, TD2 type 0
    assert_eq!(
        Atr::parse(&[0x3B, 0x80, 0x81, 0x00, 0x01]),
        Err(AtrError::ProtocolOrder)
    );
}

#[test]
fn the_check_byte_covers_t0_to_tck_and_not_ts() {
    // TS inverse with the same body and the same TCK is equally valid
    assert!(Atr::parse(&[0x3F, 0x80, 0x01, 0x81]).is_ok());
}
