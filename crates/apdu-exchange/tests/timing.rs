//! The deadlines of `apdu_exchange::timing` against ISO/IEC 7816-3:2006 §8.3, §10.2, §10.3.4, §11.2, §11.4.3.
//!
//! Every expected number is `constructed`: worked by hand from the formula in the test's comment, in clock
//! cycles of CLK (`F` is 372, so with `D` = 1 one etu is 372 cycles), and not taken from a card or from
//! the crate.

use apdu_core::t1::Params;
use apdu_core::{ClockCycles, FiDi, TimingError};
use apdu_exchange::t1::{Event, Step, T1Engine};
use apdu_exchange::timing::{T0Timing, T1Timing};

fn cycles(c: ClockCycles) -> (u64, u64) {
    let c = c.reduced();
    (c.num, c.den)
}

fn t1(params: Params, n: u8) -> T1Timing {
    T1Timing {
        etu: FiDi::DEFAULT,
        ratio: FiDi::DEFAULT,
        params,
        extra_guard_time: n,
    }
}

fn t0(wi: u8, n: u8) -> T0Timing {
    T0Timing {
        etu: FiDi::DEFAULT,
        indicated: FiDi::DEFAULT,
        ratio: FiDi::DEFAULT,
        wi,
        extra_guard_time: n,
    }
}

#[test]
fn bwt_is_11_etu_plus_2_to_the_bwi_times_960_times_fd_over_f() {
    // Default BWI 4, F 372, D 1: 11 x 372 + 16 x 960 x 372 = 4 092 + 5 713 920 = 5 718 012 cycles.
    assert_eq!(
        cycles(t1(Params::DEFAULT, 0).bwt().unwrap()),
        (5_718_012, 1)
    );
    // BWI 9: 11 x 372 + 512 x 960 x 372 = 4 092 + 182 845 440 = 182 849 532.
    let p = Params {
        bwi: 9,
        ..Params::DEFAULT
    };
    assert_eq!(cycles(t1(p, 0).bwt().unwrap()), (182_849_532, 1));
    // BWI 10 is reserved (§11.4.3 "A" to "F"), reported not guessed.
    let p = Params {
        bwi: 10,
        ..Params::DEFAULT
    };
    assert_eq!(t1(p, 0).bwt(), Err(TimingError::ReservedBwi(10)));
}

#[test]
fn a_wtx_multiplier_scales_the_whole_bwt_and_a_normal_send_waits_one_bwt() {
    // Rule 3: "an integer multiplier of the BWT value": 3 x 5 718 012 = 17 154 036.
    let t = t1(Params::DEFAULT, 0);
    assert_eq!(cycles(t.block_wait(3).unwrap()), (17_154_036, 1));
    assert_eq!(cycles(t.block_wait(1).unwrap()), (5_718_012, 1));
    assert_eq!(cycles(t.block_wait(0).unwrap()), (0, 1));
}

#[test]
fn the_wait_after_each_step_send_follows_its_multiplier() {
    // Tie the helper to the engine: the multiplier `Step::Send` reports is the one `block_wait` is given.
    let mut eng = T1Engine::new(Params::DEFAULT, 0).unwrap();
    let (mut tx, mut out) = ([0u8; 258], [0u8; 64]);
    let cmd = [0x00, 0xA4, 0x04, 0x00];
    let t = t1(Params::DEFAULT, 0);
    let Step::Send { bwt_multiplier, .. } =
        eng.step(&cmd, Event::Start, &mut tx, &mut out).unwrap()
    else {
        panic!("expected Send");
    };
    assert_eq!(
        cycles(t.block_wait(bwt_multiplier).unwrap()),
        (5_718_012, 1)
    );
    // S(WTX request, 3): LRC of `00 C3 01 03` is `C1` (constructed)
    let wtx = [0x00, 0xC3, 0x01, 0x03, 0xC1];
    let Step::Send { bwt_multiplier, .. } = eng
        .step(&cmd, Event::Received(&wtx), &mut tx, &mut out)
        .unwrap()
    else {
        panic!("expected Send");
    };
    assert_eq!(bwt_multiplier, 3);
    assert_eq!(
        cycles(t.block_wait(bwt_multiplier).unwrap()),
        (17_154_036, 1)
    );
}

#[test]
fn bwt_uses_the_negotiated_d_for_the_etu_term_only() {
    // TA1 `14` is Fi 372, Di 8 (etu 46,5 cycles): 11 x 372 / 8 + 16 x 960 x 372 = 511,5 + 5 713 920 cycles
    // = 11 428 863 / 2.
    let fidi = FiDi::from_byte(0x14).unwrap();
    let t = T1Timing {
        etu: fidi,
        ratio: fidi,
        params: Params::DEFAULT,
        extra_guard_time: 0,
    };
    assert_eq!(cycles(t.bwt().unwrap()), (11_428_863, 2));
}

#[test]
fn cwt_is_11_plus_2_to_the_cwi_etu() {
    // Default CWI 13: 11 + 8 192 = 8 203 etu x 372 = 3 051 516 cycles.
    assert_eq!(
        cycles(t1(Params::DEFAULT, 0).cwt().unwrap()),
        (3_051_516, 1)
    );
    // CWI 0: "the minimum value is CWT = 12 etu" = 4 464 cycles.
    let p = Params {
        cwi: 0,
        ..Params::DEFAULT
    };
    assert_eq!(cycles(t1(p, 0).cwt().unwrap()), (4_464, 1));
    let p = Params {
        cwi: 16,
        ..Params::DEFAULT
    };
    assert_eq!(t1(p, 0).cwt(), Err(TimingError::InvalidCwi(16)));
}

#[test]
fn bgt_is_22_etu_and_cgt_follows_the_extra_guard_time() {
    let t = t1(Params::DEFAULT, 0);
    assert_eq!(cycles(t.bgt()), (8_184, 1)); // 22 x 372
    assert_eq!(cycles(t.cgt()), (4_464, 1)); // N = 0: GT = 12 etu
    // N = 5: 12 etu + R x N / f with R = 372: 4 464 + 1 860 = 6 324 cycles.
    assert_eq!(cycles(t1(Params::DEFAULT, 5).cgt()), (6_324, 1));
    // N = 255 in T=1: CGT = 11 etu "in both directions" = 4 092.
    assert_eq!(cycles(t1(Params::DEFAULT, 255).cgt()), (4_092, 1));
}

#[test]
fn the_silence_of_rule_6_1_is_the_larger_of_cwt_and_bgt() {
    // Default CWT 3 051 516 > BGT 8 184.
    assert_eq!(
        cycles(t1(Params::DEFAULT, 0).loss_of_sync_silence().unwrap()),
        (3_051_516, 1)
    );
    // CWI 0: CWT 12 etu = 4 464 < BGT 22 etu = 8 184, so the silence is the block guard time.
    let p = Params {
        cwi: 0,
        ..Params::DEFAULT
    };
    assert_eq!(cycles(t1(p, 0).loss_of_sync_silence().unwrap()), (8_184, 1));
}

#[test]
fn the_t0_waiting_time_and_the_other_t0_delays() {
    // WI default 10: 10 x 960 x 372 = 3 571 200 cycles; WI 1: 357 120.
    assert_eq!(cycles(t0(10, 0).wt().unwrap()), (3_571_200, 1));
    assert_eq!(cycles(t0(1, 0).wt().unwrap()), (357_120, 1));
    assert_eq!(t0(0, 0).wt(), Err(TimingError::ReservedWi));
    // GT = 12 etu = 4 464, N = 5 adds 1 860; N = 255 is 12 etu.
    assert_eq!(cycles(t0(10, 0).gt()), (4_464, 1));
    assert_eq!(cycles(t0(10, 5).gt()), (6_324, 1));
    assert_eq!(cycles(t0(10, 255).gt()), (4_464, 1));
    // 12 etu after SW2 (§10.3.4) = 4 464 cycles; no 16 etu delay unless D = 64.
    assert_eq!(cycles(t0(10, 0).completion_after_sw2()), (4_464, 1));
    assert_eq!(t0(10, 0).command_delay(), None);
    // TA1 `17`: Fi 372, Di 64, 16 etu = 16 x 372 / 64 = 93 cycles.
    let fidi = FiDi::from_byte(0x17).unwrap();
    let t = T0Timing {
        etu: fidi,
        indicated: fidi,
        ratio: fidi,
        wi: 10,
        extra_guard_time: 0,
    };
    assert_eq!(cycles(t.command_delay().unwrap()), (93, 1));
}

/// §10.2 takes `Fi` from `TA1`, also after a PPS that left the default pair in force.
#[test]
fn the_t0_waiting_time_takes_fi_from_ta1_not_from_the_pair_in_force() {
    // TA1 `94`: Fi 512. WT = 10 x 960 x 512 = 4 915 200 cycles.
    let t = T0Timing {
        indicated: FiDi::from_byte(0x94).unwrap(),
        ..t0(10, 0)
    };
    assert_eq!(cycles(t.wt().unwrap()), (4_915_200, 1));
}
