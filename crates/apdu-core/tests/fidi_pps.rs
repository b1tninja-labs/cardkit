//! `Fi`, `Di`, the T=1 waiting times and the PPS frame against ISO/IEC 7816-3:2006 §8.3, §9, §11.2, §11.4.3.
//!
//! The two tables below were typed from the standard's Tables 7 and 8 as the PDF's raw text extraction gives them
//! (one row of codes, then one row of values), after reconciling that extraction cell by cell with the layout
//! extraction. Every other vector is `constructed`: worked by hand from the formula, written as a literal.

use apdu_core::{
    Atr, ClockCycles, Di, ExchangeError, Fi, FiDi, FiDiError, MAX_PPS_LEN, PPSS, Pps, PpsError,
    TimingError,
};

/// Table 7: (bits 8 to 5, Fi, f (max.) in kHz); `None` is RFU.
const TABLE_7: [(u8, Option<(u16, u32)>); 16] = [
    (0b0000, Some((372, 4_000))),
    (0b0001, Some((372, 5_000))),
    (0b0010, Some((558, 6_000))),
    (0b0011, Some((744, 8_000))),
    (0b0100, Some((1116, 12_000))),
    (0b0101, Some((1488, 16_000))),
    (0b0110, Some((1860, 20_000))),
    (0b0111, None),
    (0b1000, None),
    (0b1001, Some((512, 5_000))),
    (0b1010, Some((768, 7_500))),
    (0b1011, Some((1024, 10_000))),
    (0b1100, Some((1536, 15_000))),
    (0b1101, Some((2048, 20_000))),
    (0b1110, None),
    (0b1111, None),
];

/// Table 8: (bits 4 to 1, Di); `None` is RFU.
const TABLE_8: [(u8, Option<u8>); 16] = [
    (0b0000, None),
    (0b0001, Some(1)),
    (0b0010, Some(2)),
    (0b0011, Some(4)),
    (0b0100, Some(8)),
    (0b0101, Some(16)),
    (0b0110, Some(32)),
    (0b0111, Some(64)),
    (0b1000, Some(12)),
    (0b1001, Some(20)),
    (0b1010, None),
    (0b1011, None),
    (0b1100, None),
    (0b1101, None),
    (0b1110, None),
    (0b1111, None),
];

#[test]
fn table_7_gives_fi_and_f_max_for_every_code() {
    for (bits, want) in TABLE_7 {
        let got = Fi::from_bits(bits).map(|fi| (fi.value(), fi.f_max_khz()));
        assert_eq!(got, want, "{bits:04b}");
    }
}

#[test]
fn table_8_gives_di_for_every_code() {
    for (bits, want) in TABLE_8 {
        assert_eq!(Di::from_bits(bits).map(Di::value), want, "{bits:04b}");
    }
}

#[test]
fn fi_reads_the_high_nibble_and_di_the_low_one() {
    // constructed: 0x96 = Fi code 1001 (512), Di code 0110 (32)
    let v = FiDi::from_byte(0x96).unwrap();
    assert_eq!((v.fi.value(), v.di.value()), (512, 32));
    // 0x18 = Fi code 0001 (372, 5 MHz), Di code 1000 (12)
    let v = FiDi::from_byte(0x18).unwrap();
    assert_eq!(
        (v.fi.value(), v.fi.f_max_khz(), v.di.value()),
        (372, 5_000, 12)
    );
}

#[test]
fn reserved_codes_are_refused_and_fi_is_reported_first() {
    assert_eq!(
        FiDi::from_byte(0x71),
        Err(FiDiError::ReservedFi { bits: 0b0111 })
    );
    assert_eq!(
        FiDi::from_byte(0xF1),
        Err(FiDiError::ReservedFi { bits: 0b1111 })
    );
    assert_eq!(
        FiDi::from_byte(0x10),
        Err(FiDiError::ReservedDi { bits: 0 })
    );
    assert_eq!(
        FiDi::from_byte(0x1A),
        Err(FiDiError::ReservedDi { bits: 0b1010 })
    );
    // both reserved: Fi wins
    assert_eq!(
        FiDi::from_byte(0x8F),
        Err(FiDiError::ReservedFi { bits: 0b1000 })
    );
}

#[test]
fn every_valid_byte_round_trips_to_a_byte_with_the_same_values() {
    for byte in 0..=255u8 {
        let Ok(v) = FiDi::from_byte(byte) else {
            continue;
        };
        let again = FiDi::from_byte(v.to_byte()).unwrap();
        assert_eq!(again.fi.value(), v.fi.value(), "{byte:02X}");
        assert_eq!(again.di, v.di, "{byte:02X}");
    }
    // 0000 and 0001 both mean 372: the encoder picks 0001 for the default, 0000 only when 4 MHz is the maximum
    assert_eq!(FiDi::DEFAULT.to_byte(), 0x11);
    assert_eq!(FiDi::from_byte(0x01).unwrap().to_byte(), 0x01);
}

#[test]
fn the_defaults_are_372_1_and_5_mhz_and_equal_code_0x11() {
    assert_eq!(FiDi::DEFAULT, FiDi::from_byte(0x11).unwrap());
    assert_eq!(FiDi::DEFAULT.fi.f_max_khz(), 5_000);
}

#[test]
fn an_atr_without_ta1_has_the_defaults_and_one_with_ta1_has_its_values() {
    // constructed: 3B 00 (T0 only)
    let atr = Atr::parse(&[0x3B, 0x00]).unwrap();
    assert_eq!(atr.fi_di(), Ok(FiDi::DEFAULT));
    // constructed: 3B 10 96, TA1 = 96 (Fi 512, Di 32)
    let atr = Atr::parse(&[0x3B, 0x10, 0x96]).unwrap();
    let v = atr.fi_di().unwrap();
    assert_eq!((v.fi.value(), v.di.value()), (512, 32));
    assert_eq!(atr.ta1(), Some(0x96));
    // constructed: 3B 10 71, TA1 with reserved Fi
    let atr = Atr::parse(&[0x3B, 0x10, 0x71]).unwrap();
    assert_eq!(atr.fi_di(), Err(FiDiError::ReservedFi { bits: 7 }));
}

#[test]
fn the_etu_is_f_over_d_and_the_bit_rate_its_inverse() {
    // constructed: 3 571 200 Hz / 372 = 9600 bit/s exactly
    assert_eq!(FiDi::DEFAULT.bit_rate(3_571_200), 9_600);
    // constructed: Fi 512, Di 32 at 4 MHz: 4 000 000 * 32 / 512 = 250 000
    let v = FiDi::from_byte(0x96).unwrap();
    assert_eq!(v.bit_rate(4_000_000), 250_000);
    assert_eq!(v.etu(), ClockCycles { num: 512, den: 32 });
    // constructed: Fi 372, Di 64 is 372/64 = 5,8125 cycles, not a whole number
    let v = FiDi::from_byte(0x17).unwrap();
    assert_eq!(v.etu().floor(), 5);
    assert_eq!(v.etu().ceil(), 6);
}

#[test]
fn cwt_is_11_plus_two_to_the_cwi_etu() {
    // constructed: Fi 372, Di 1: etu = 372 cycles; CWI 0 gives 12 etu (the standard's stated minimum)
    let v = FiDi::DEFAULT;
    assert_eq!(v.cwt(0).unwrap().ceil(), 12 * 372);
    assert_eq!(v.cwt(13).unwrap().ceil(), (11 + 8192) * 372);
    assert_eq!(v.cwt(15).unwrap().ceil(), (11 + 32768) * 372);
    assert_eq!(v.cwt(16), Err(TimingError::InvalidCwi(16)));
    // constructed: Di 4 divides the etu: 372/4 = 93 cycles, CWI 3 gives 19 etu
    let v = FiDi::from_byte(0x13).unwrap();
    assert_eq!(
        v.cwt(3).unwrap(),
        ClockCycles {
            num: 19 * 372,
            den: 4
        }
    );
    assert_eq!(v.cwt(3).unwrap().ceil(), 19 * 93);
}

#[test]
fn bwt_is_11_etu_plus_two_to_the_bwi_times_960_times_fd_over_f() {
    // constructed: default Fi, Di, BWI 4 (the default): 11 * 372 = 4092; 16 * 960 = 15360; 15360 * 372 = 5 713 920; sum = 5 718 012
    assert_eq!(FiDi::DEFAULT.bwt(4).unwrap().ceil(), 5_718_012);
    // BWI 0: 11 * 372 + 960 * 372 = 361 212
    assert_eq!(FiDi::DEFAULT.bwt(0).unwrap().ceil(), 361_212);
    // BWI 9: 512 * 960 = 491 520; * 372 = 182 845 440; + 4092 = 182 849 532
    assert_eq!(FiDi::DEFAULT.bwt(9).unwrap().ceil(), 182_849_532);
    assert_eq!(FiDi::DEFAULT.bwt(10), Err(TimingError::ReservedBwi(10)));
}

#[test]
fn bwt_uses_the_negotiated_f_for_the_etu_but_the_default_fd_for_the_second_term() {
    // constructed: Fi 512, Di 1, BWI 0: 11 * 512 + 960 * 372 = 5632 + 357 120 = 362 752
    let v = FiDi::from_byte(0x91).unwrap();
    assert_eq!(v.bwt(0).unwrap().ceil(), 362_752);
    // constructed: Fi 372, Di 2, BWI 0: (11 * 372 + 960 * 372 * 2) / 2 = (4092 + 714 240) / 2 = 359 166
    let v = FiDi::from_byte(0x12).unwrap();
    assert_eq!(
        v.bwt(0).unwrap(),
        ClockCycles {
            num: 718_332,
            den: 2
        }
    );
    assert_eq!(v.bwt(0).unwrap().floor(), 359_166);
}

#[test]
fn bwt_in_time_at_a_clock() {
    // constructed: default, BWI 4, 3 571 200 Hz: 5 718 012 cycles take 1,6011458... s, so 1 601 145 834 ns rounded up
    let ns = FiDi::DEFAULT.bwt(4).unwrap().nanos_ceil(3_571_200).unwrap();
    assert_eq!(ns, 1_601_145_834);
    assert_eq!(FiDi::DEFAULT.bwt(4).unwrap().nanos_ceil(0), None);
}

#[test]
fn bgt_is_22_etu() {
    // constructed: 22 * 372 cycles at the default
    assert_eq!(FiDi::DEFAULT.bgt().ceil(), 22 * 372);
    let v = FiDi::from_byte(0x18).unwrap();
    assert_eq!(
        v.bgt(),
        ClockCycles {
            num: 22 * 372,
            den: 12
        }
    );
}

// --- PPS (§9) -----------------------------------------------------------------------------------

#[test]
fn a_request_with_pps1_encodes_ppss_pps0_pps1_pck() {
    // constructed: T=1, PPS1 = 96. PPS0 = 11 (bit 5 + type 1); PCK = FF ^ 11 ^ 96 = 78
    let req = Pps::request(1, Some(FiDi::from_byte(0x96).unwrap()), None).unwrap();
    assert_eq!(req.len(), 4);
    assert_eq!(&req.encode()[..4], &[0xFF, 0x11, 0x96, 0x78]);
}

#[test]
fn the_presence_bits_are_5_6_7_for_pps1_pps2_pps3() {
    // constructed: T=0, PPS1 = 11, PPS2 = 00, PPS3 = 5A
    // PPS0 = 70; PCK = FF ^ 70 ^ 11 ^ 00 ^ 5A = C4
    let p = Pps::new(0, Some(0x11), Some(0x00), Some(0x5A)).unwrap();
    assert_eq!(p.pps0(), 0x70);
    assert_eq!(p.len(), MAX_PPS_LEN);
    assert_eq!(p.encode(), [0xFF, 0x70, 0x11, 0x00, 0x5A, 0xC4]);
    // each bit alone
    assert_eq!(Pps::new(1, Some(0), None, None).unwrap().pps0(), 0x11);
    assert_eq!(Pps::new(1, None, Some(0), None).unwrap().pps0(), 0x21);
    assert_eq!(Pps::new(1, None, None, Some(0)).unwrap().pps0(), 0x41);
}

#[test]
fn parse_inverts_encode() {
    for t in 0..=15u8 {
        for mask in 0..8u8 {
            let pick = |bit: u8, v: u8| (mask & bit != 0).then_some(v);
            let p = Pps::new(t, pick(1, 0x95), pick(2, 0x03), pick(4, 0xA5)).unwrap();
            let bytes = p.encode();
            assert_eq!(PPSS, bytes[0]);
            assert_eq!(Pps::parse(&bytes[..p.len()]), Ok(p), "t={t} mask={mask}");
        }
    }
}

#[test]
fn parse_refuses_each_broken_frame_with_its_own_error() {
    assert_eq!(Pps::parse(&[]), Err(PpsError::TooShort));
    assert_eq!(Pps::parse(&[0xFF, 0x00]), Err(PpsError::TooShort));
    assert_eq!(
        Pps::parse(&[0xFE, 0x00, 0xFE]),
        Err(PpsError::BadPpss { ppss: 0xFE })
    );
    // bit 8 of PPS0 set; the check byte is right (FF ^ 81 = 7E)
    assert_eq!(Pps::parse(&[0xFF, 0x81, 0x7E]), Err(PpsError::ReservedBit));
    // PPS0 announces PPS1 but only PCK follows
    assert_eq!(Pps::parse(&[0xFF, 0x11, 0xEE]), Err(PpsError::Truncated));
    // PPS0 announces nothing but two bytes follow
    assert_eq!(
        Pps::parse(&[0xFF, 0x01, 0x00, 0xFE]),
        Err(PpsError::TrailingBytes)
    );
    // wrong PCK
    assert_eq!(Pps::parse(&[0xFF, 0x01, 0xFF]), Err(PpsError::BadCheck));
    // PCK that would be right without PPSS in the sum: 01 alone
    assert_eq!(Pps::parse(&[0xFF, 0x01, 0x01]), Err(PpsError::BadCheck));
    assert_eq!(
        Pps::new(16, None, None, None),
        Err(PpsError::InvalidType { t: 16 })
    );
}

#[test]
fn a_pps0_with_type_15_is_accepted_like_any_other_type() {
    // §9.2: bits 4 to 1 "encode a type T" and the clause restricts nothing (T=15 is invalid only in TD1, §8.2.3);
    // constructed: PPS0 0F, PCK FF ^ 0F = F0; with PPS1 96: PPS0 1F, PCK FF ^ 1F ^ 96 = 76
    let bare = Pps::parse(&[0xFF, 0x0F, 0xF0]).unwrap();
    assert_eq!((bare.pps0(), bare.len()), (0x0F, 3));
    let with_pps1 = Pps::parse(&[0xFF, 0x1F, 0x96, 0x76]).unwrap();
    assert_eq!(with_pps1.pps0(), 0x1F);
    assert_eq!(Pps::new(15, Some(0x96), None, None), Ok(with_pps1));
    // an identical response of type 15 is a successful exchange
    assert_eq!(with_pps1.accepts(&with_pps1).unwrap().protocol, 15);
}

#[test]
fn pps1_decodes_as_ta1_and_absent_means_fd_dd() {
    let p = Pps::parse(&[0xFF, 0x11, 0x96, 0x78]).unwrap();
    let v = p.fi_di().unwrap();
    assert_eq!((v.fi.value(), v.di.value()), (512, 32));
    let p = Pps::parse(&[0xFF, 0x01, 0xFE]).unwrap();
    assert_eq!(p.fi_di(), Ok(FiDi::DEFAULT));
    // a reserved Di in PPS1 parses as a frame and fails on decoding; constructed: PPS0 11, PPS1 1F, PCK FF^11^1F = F1
    let p = Pps::parse(&[0xFF, 0x11, 0x1F, 0xF1]).unwrap();
    assert_eq!(p.fi_di(), Err(FiDiError::ReservedDi { bits: 0xF }));
}

#[test]
fn an_identical_response_is_a_successful_exchange() {
    let req = Pps::request(1, Some(FiDi::from_byte(0x96).unwrap()), None).unwrap();
    let n = req.accepts(&req).unwrap();
    assert_eq!(n.protocol, 1);
    assert_eq!((n.fi_di.fi.value(), n.fi_di.di.value()), (512, 32));
    assert_eq!(n.pps2, None);
}

#[test]
fn a_response_without_pps1_continues_with_fd_and_dd() {
    // constructed: request proposes 96, the card answers T=1 with bit 5 cleared
    let req = Pps::request(1, Some(FiDi::from_byte(0x96).unwrap()), None).unwrap();
    let resp = Pps::new(1, None, None, None).unwrap();
    assert_eq!(req.accepts(&resp).unwrap().fi_di, FiDi::DEFAULT);
}

#[test]
fn a_response_that_drops_pps2_means_no_spu_and_one_that_echoes_it_keeps_it() {
    let req = Pps::new(1, Some(0x11), Some(0x02), None).unwrap();
    let dropped = Pps::new(1, Some(0x11), None, None).unwrap();
    assert_eq!(req.accepts(&dropped).unwrap().pps2, None);
    assert_eq!(req.accepts(&req).unwrap().pps2, Some(0x02));
}

#[test]
fn a_response_that_changes_or_adds_something_is_refused() {
    let req = Pps::new(1, Some(0x11), None, None).unwrap();
    assert_eq!(
        req.accepts(&Pps::new(0, Some(0x11), None, None).unwrap()),
        Err(ExchangeError::TypeDiffers)
    );
    assert_eq!(
        req.accepts(&Pps::new(1, Some(0x12), None, None).unwrap()),
        Err(ExchangeError::ByteChanged { which: 1 })
    );
    assert_eq!(
        req.accepts(&Pps::new(1, Some(0x11), Some(0), None).unwrap()),
        Err(ExchangeError::ByteAdded { which: 2 })
    );
    assert_eq!(
        req.accepts(&Pps::new(1, Some(0x11), None, Some(0)).unwrap()),
        Err(ExchangeError::ByteAdded { which: 3 })
    );
    let no_pps1 = Pps::new(1, None, None, None).unwrap();
    assert_eq!(
        no_pps1.accepts(&Pps::new(1, Some(0x11), None, None).unwrap()),
        Err(ExchangeError::ByteAdded { which: 1 })
    );
}

#[test]
fn an_echoed_pps1_that_does_not_decode_is_refused() {
    // constructed: the request itself carries a reserved Di and the card echoes it
    let req = Pps::new(1, Some(0x1F), None, None).unwrap();
    assert_eq!(
        req.accepts(&req),
        Err(ExchangeError::Pps1(FiDiError::ReservedDi { bits: 0xF }))
    );
}
