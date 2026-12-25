//! The guard times, the clock limits, `TA2` and `TC2` against ISO/IEC 7816-3:2006 §5.2.3, §6.3.1, §8.3, §10.2 and
//! §11.2, read from the PDF with `pdftotext -raw`. The standard prints formulas and no worked Answer-to-Reset for
//! these, so every byte vector and every expected number below is `constructed`: worked by hand from the formula and
//! written as a literal.

use apdu_core::{
    Atr, CLOCK_ACTIVATION_MAX_HZ, CLOCK_MIN_HZ, ClockCycles, ClockError, ClockPhase, Fi, FiDi,
    FiDiError, SpuUse, StartingParameters, TimingError,
};

const fn cycles(n: u64) -> ClockCycles {
    ClockCycles { num: n, den: 1 }
}

/// Appends the check byte (exclusive-or of `T0` to the last byte).
fn with_tck(bytes: &[u8]) -> Vec<u8> {
    let tck = bytes[1..].iter().fold(0, |a, b| a ^ b);
    let mut v = bytes.to_vec();
    v.push(tck);
    v
}

fn fidi(byte: u8) -> FiDi {
    FiDi::from_byte(byte).unwrap()
}

// ---- GT and CGT, §8.3 (TC1) and §11.2 ----

#[test]
fn gt_without_t15_is_12_plus_n_etu() {
    // constructed: R = F / D, so R x N / f is N etu. Fi 372, Di 1: an etu is 372 cycles.
    let d = FiDi::DEFAULT;
    assert_eq!(d.guard_time(d, 0), cycles(12 * 372));
    assert_eq!(d.guard_time(d, 5), cycles(17 * 372));
    // Fi 512 (1001), Di 8 (0100): an etu is 64 cycles; N = 3 gives 15 etu = 960 cycles
    let e = fidi(0x94);
    assert_eq!(e.guard_time(e, 3), cycles(960));
    // N = 254 is the largest N the formula covers
    assert_eq!(e.guard_time(e, 254), cycles(266 * 64));
}

#[test]
fn gt_with_n_255_is_12_etu_for_pps_and_t0() {
    // §8.3: "GT = 12 etu in PPS (see 9) and in T=0 (see 10)" for N = 255
    let d = FiDi::DEFAULT;
    assert_eq!(d.guard_time(d, 255), cycles(12 * 372));
    let e = fidi(0x94);
    assert_eq!(e.guard_time(e, 255), cycles(12 * 64));
}

#[test]
fn gt_with_t15_takes_r_from_ta1_not_from_the_etu_in_force() {
    // constructed: the etu in force is Fd/Dd = 372/1; TA1 indicates Fi 512, Di 8, so R = 64.
    // N = 2: GT = 12 x 372 + 64 x 2 = 4464 + 128 = 4592 cycles
    let d = FiDi::DEFAULT;
    assert_eq!(d.guard_time(fidi(0x94), 2), cycles(4592));
    // a non-integer R: Fi 372, Di 64 (code 0x07) is 5,8125 cycles, i.e. 93/16; N = 16 adds exactly 93 cycles
    assert_eq!(d.guard_time(fidi(0x07), 16), cycles(4464 + 93));
}

#[test]
fn cgt_of_t1_is_gt_for_n_up_to_254_and_11_etu_for_255() {
    let d = FiDi::DEFAULT;
    assert_eq!(d.t1_character_guard_time(d, 0), cycles(12 * 372));
    assert_eq!(d.t1_character_guard_time(d, 254), cycles(266 * 372));
    assert_eq!(d.t1_character_guard_time(d, 255), cycles(11 * 372));
    // "CGT = 11 etu in both directions": it follows the etu
    let e = fidi(0x94);
    assert_eq!(e.t1_character_guard_time(e, 255), cycles(11 * 64));
}

#[test]
fn an_atr_applies_its_own_tc1_and_decides_r_by_the_presence_of_t15() {
    // constructed: T0 D0 (TA1 TC1 TD1), TA1 94, TC1 02, TD1 80 (T=0, TD2 follows), TD2 1F (T=15, TA3 follows), TA3 00
    let with_t15 = with_tck(&[0x3B, 0xD0, 0x94, 0x02, 0x80, 0x1F, 0x00]);
    let atr = Atr::parse(&with_t15).unwrap();
    assert_eq!(atr.extra_guard_time(), 2);
    assert_eq!(atr.guard_time(FiDi::DEFAULT).unwrap(), cycles(4592));
    // the same TA1 and TC1 without T=15: R is the etu in force, so N = 2 adds two etu
    // T0 D0: TA1 94, TC1 02, TD1 00 (T=0, nothing follows)
    let without = Atr::parse(&[0x3B, 0xD0, 0x94, 0x02, 0x00]).unwrap();
    assert_eq!(without.guard_time(FiDi::DEFAULT).unwrap(), cycles(14 * 372));
    // CGT of T=1 for N = 255
    let n255 = Atr::parse(&[0x3B, 0xD0, 0x94, 0xFF, 0x00]).unwrap();
    assert_eq!(
        n255.t1_character_guard_time(FiDi::DEFAULT).unwrap(),
        cycles(11 * 372)
    );
    assert_eq!(n255.guard_time(FiDi::DEFAULT).unwrap(), cycles(12 * 372));
    // no TC1: N = 0
    let plain = Atr::parse(&[0x3B, 0x00]).unwrap();
    assert_eq!(plain.guard_time(FiDi::DEFAULT).unwrap(), cycles(12 * 372));
}

#[test]
fn a_reserved_ta1_matters_to_the_guard_time_only_when_t15_makes_r_come_from_it() {
    // TA1 = 0x70: Fi code 0111 is reserved
    let with_t15 = with_tck(&[0x3B, 0xD0, 0x70, 0x00, 0x80, 0x1F, 0x00]);
    let atr = Atr::parse(&with_t15).unwrap();
    assert!(matches!(
        atr.guard_time(FiDi::DEFAULT),
        Err(FiDiError::ReservedFi { .. })
    ));
    let without = Atr::parse(&[0x3B, 0xD0, 0x70, 0x00, 0x00]).unwrap();
    assert_eq!(without.guard_time(FiDi::DEFAULT).unwrap(), cycles(12 * 372));
}

// ---- f (max.) and the clock, §5.2.3 ----

#[test]
fn the_clock_limits_are_1_mhz_and_5_mhz_at_activation() {
    assert_eq!(CLOCK_MIN_HZ, 1_000_000);
    assert_eq!(CLOCK_ACTIVATION_MAX_HZ, 5_000_000);
    let fi = Fi::DEFAULT;
    for phase in [ClockPhase::ActivationOrColdReset, ClockPhase::Operation] {
        assert_eq!(fi.check_clock(1_000_000, phase), Ok(()));
        assert_eq!(
            fi.check_clock(999_999, phase),
            Err(ClockError::BelowMinimum { f_hz: 999_999 })
        );
    }
    assert_eq!(
        fi.check_clock(5_000_000, ClockPhase::ActivationOrColdReset),
        Ok(())
    );
    assert_eq!(
        fi.check_clock(5_000_001, ClockPhase::ActivationOrColdReset),
        Err(ClockError::AboveActivationMaximum { f_hz: 5_000_001 })
    );
}

#[test]
fn in_operation_the_limit_is_the_f_max_of_the_fi_row() {
    // Table 7 rows: code 0000 4 MHz, 0001 5, 1010 7,5, 0110 20
    for (code, f_max) in [
        (0b0000, 4_000_000),
        (0b0001, 5_000_000),
        (0b1010, 7_500_000),
        (0b0110, 20_000_000),
    ] {
        let fi = Fi::from_bits(code).unwrap();
        assert_eq!(
            fi.check_clock(f_max, ClockPhase::Operation),
            Ok(()),
            "{code:04b}"
        );
        assert_eq!(
            fi.check_clock(f_max + 1, ClockPhase::Operation),
            Err(ClockError::AboveCardMaximum {
                f_hz: f_max + 1,
                f_max_hz: f_max
            }),
            "{code:04b}"
        );
    }
    // a card with a 20 MHz row may be clocked at 6 MHz in operation, not during activation
    let fast = Fi::from_bits(0b0110).unwrap();
    assert_eq!(fast.check_clock(6_000_000, ClockPhase::Operation), Ok(()));
    assert!(
        fast.check_clock(6_000_000, ClockPhase::ActivationOrColdReset)
            .is_err()
    );
}

// ---- TA2, §6.3.1 and §8.3 ----

#[test]
fn ta2_decides_which_fi_and_di_are_in_force() {
    // constructed: T0 90 (TA1 TD1), TA1 94, TD1 10 (TA2 follows, T=0), TA2 as below
    // no TA2 (negotiable mode): Fd and Dd continue, TA1 is only an offer
    let negotiable = Atr::parse(&[0x3B, 0x10, 0x94]).unwrap();
    assert_eq!(
        negotiable.starting_parameters(),
        Ok(StartingParameters::Negotiable {
            indicated: fidi(0x94)
        })
    );
    // TA2 with bit 5 clear (here 00): TA1 applies
    let specific = Atr::parse(&[0x3B, 0x90, 0x94, 0x10, 0x00]).unwrap();
    assert_eq!(
        specific.starting_parameters(),
        Ok(StartingParameters::Specific(fidi(0x94)))
    );
    // TA2 with bit 5 set (10): implicit values, TA1 does not apply
    let implicit = Atr::parse(&[0x3B, 0x90, 0x94, 0x10, 0x10]).unwrap();
    assert_eq!(
        implicit.starting_parameters(),
        Ok(StartingParameters::SpecificImplicit)
    );
    // `fi_di` still reports what TA1 says, which is not what is in force
    assert_eq!(implicit.fi_di(), Ok(fidi(0x94)));
}

#[test]
fn a_reserved_ta1_is_an_error_unless_ta2_makes_it_irrelevant() {
    // TA1 = 0x70, Fi code 0111 reserved
    let negotiable = Atr::parse(&[0x3B, 0x10, 0x70]).unwrap();
    assert!(negotiable.starting_parameters().is_err());
    let specific = Atr::parse(&[0x3B, 0x90, 0x70, 0x10, 0x00]).unwrap();
    assert!(specific.starting_parameters().is_err());
    let implicit = Atr::parse(&[0x3B, 0x90, 0x70, 0x10, 0x10]).unwrap();
    assert_eq!(
        implicit.starting_parameters(),
        Ok(StartingParameters::SpecificImplicit)
    );
}

// ---- TC2 and the waiting time of T=0, §10.2 ----

#[test]
fn wi_defaults_to_10_and_comes_from_tc2() {
    assert_eq!(Atr::parse(&[0x3B, 0x00]).unwrap().waiting_integer(), 10);
    // constructed: T0 80 (TD1), TD1 40 (TC2 follows, T=0), TC2 14
    let atr = Atr::parse(&[0x3B, 0x80, 0x40, 0x14]).unwrap();
    assert_eq!(atr.waiting_integer(), 0x14);
}

#[test]
fn the_t0_waiting_time_is_wi_times_960_times_fi() {
    // WI 10, Fi 372: 10 x 960 x 372 = 3 571 200 cycles
    assert_eq!(FiDi::DEFAULT.t0_waiting_time(10), Ok(cycles(3_571_200)));
    // WI 20, Fi 512 (code 1001): 20 x 960 x 512 = 9 830 400; Di does not enter
    assert_eq!(fidi(0x94).t0_waiting_time(20), Ok(cycles(9_830_400)));
    assert_eq!(fidi(0x91).t0_waiting_time(20), Ok(cycles(9_830_400)));
    // WI 00 is reserved
    assert_eq!(
        FiDi::DEFAULT.t0_waiting_time(0),
        Err(TimingError::ReservedWi)
    );
    assert_eq!(
        FiDi::DEFAULT.t0_waiting_time(255),
        Ok(cycles(255 * 960 * 372))
    );
}

#[test]
fn d64_in_t0_asks_for_a_16_etu_delay_before_a_command() {
    let d64 = fidi(0x17); // Fi 372, Di 64
    assert_eq!(d64.t0_command_delay_at_d64(), Some(d64.etus(16)));
    assert_eq!(fidi(0x16).t0_command_delay_at_d64(), None);
    assert_eq!(FiDi::DEFAULT.t0_command_delay_at_d64(), None);
}

// ---- the first TB for T=15, SPU, §8.3 ----

#[test]
fn the_first_tb_for_t15_says_how_spu_is_used() {
    // constructed: T0 80 (TD1), TD1 80 (T=0, TD2 follows), TD2 2F (TB3 follows, T=15), TB3 as below, TCK
    let atr = |tb| with_tck(&[0x3B, 0x80, 0x80, 0x2F, tb]);
    for (tb, want) in [
        (0x00, SpuUse::NotUsed),
        (0x05, SpuUse::Reserved(0x05)),
        (0x7F, SpuUse::Reserved(0x7F)),
        (0x80, SpuUse::Proprietary(0x00)),
        (0x85, SpuUse::Proprietary(0x05)),
    ] {
        let bytes = atr(tb);
        assert_eq!(Atr::parse(&bytes).unwrap().spu_use(), want, "{tb:02X}");
    }
    // no TB at all: "SPU not used"
    assert_eq!(
        Atr::parse(&[0x3B, 0x00]).unwrap().spu_use(),
        SpuUse::NotUsed
    );
    let ta_only = with_tck(&[0x3B, 0x80, 0x80, 0x1F, 0x00]);
    assert_eq!(Atr::parse(&ta_only).unwrap().spu_use(), SpuUse::NotUsed);
}

/// Arguments no Answer-to-Reset can set, reachable through the public fields and parameters: the results
/// saturate instead of panicking or wrapping. Constructed.
#[test]
fn an_etu_count_or_a_cwi_too_large_for_the_result_saturates() {
    let fidi = FiDi::DEFAULT;
    assert_eq!(fidi.etus(u64::MAX), cycles(u64::MAX));
    assert_eq!(fidi.etus(u64::MAX / 372), cycles(u64::MAX / 372 * 372));
    assert_eq!(fidi.etus(u64::MAX / 372 + 1), cycles(u64::MAX));
    let mut params = apdu_core::t1::Params::DEFAULT;
    for (cwi, etu) in [
        (15, 11 + (1 << 15)),
        (31, 11 + (1u32 << 31)),
        (32, u32::MAX),
        (255, u32::MAX),
    ] {
        params.cwi = cwi;
        assert_eq!(params.cwt_etu(), etu, "CWI {cwi}");
    }
}
