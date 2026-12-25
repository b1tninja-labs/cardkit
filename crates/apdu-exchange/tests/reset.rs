//! What the interface device is told about a warm reset, ISO/IEC 7816-3:2006 §6.2.3. The figures are the
//! clause's; the inputs either side of each are `constructed`.

use apdu_exchange::reset::{
    RESET_IO_HIGH_CYCLES, RESET_LOW_CYCLES, ResetAnswer, judge_reset_answer, warm_reset_allowed,
};

#[test]
fn the_figures_of_a_warm_reset() {
    // RST low for at least 400 clock cycles; the card sets I/O to H within 200.
    assert_eq!((RESET_LOW_CYCLES, RESET_IO_HIGH_CYCLES), (400, 200));
}

#[test]
fn a_warm_reset_waits_for_ts_and_t0_and_4464_cycles_after_t0() {
    assert!(!warm_reset_allowed(None));
    assert!(!warm_reset_allowed(Some(4_463)));
    assert!(warm_reset_allowed(Some(4_464)));
}

#[test]
fn an_answer_that_has_not_begun_after_40000_cycles_deactivates() {
    assert_eq!(judge_reset_answer(Some(400)), ResetAnswer::Proceed);
    assert_eq!(judge_reset_answer(Some(40_000)), ResetAnswer::Proceed);
    assert_eq!(judge_reset_answer(Some(40_001)), ResetAnswer::Deactivate);
    assert_eq!(judge_reset_answer(None), ResetAnswer::Deactivate);
}
