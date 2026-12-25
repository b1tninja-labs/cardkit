//! What the standard tells the interface device about a warm reset (ISO/IEC 7816-3:2006 §6.2.3), as figures and
//! two judgements. No I/O and no clock: the caller drives `RST` and counts `CLK` cycles.
//!
//! [`Step::WarmReset`](crate::t1::Step::WarmReset) of the T=1 engine asks for one (the standard also allows a
//! deactivation there, rules 6.4 and 7.4.1). To perform it: keep `VCC` powered and `CLK` running, put `RST` to
//! state L for at least [`RESET_LOW_CYCLES`], ignore `I/O` meanwhile, put `RST` to state H and wait for the
//! Answer-to-Reset. The answer may differ from the previous one, so parse it afresh and build a new engine from
//! it; which parameters and protocol follow is §6.3.1 again (a PPS exchange, [`pps`](crate::pps), where it
//! applies).

/// The shortest time `RST` is held at state L, in clock cycles (delay te).
///
/// Source: ISO/IEC 7816-3:2006 §6.2.3 (Figure 2).
pub const RESET_LOW_CYCLES: u32 = 400;

/// The card sets `I/O` to state H within this many clock cycles of `RST` going to state L (delay td).
///
/// Source: ISO/IEC 7816-3:2006 §6.2.3 (Figure 2).
pub const RESET_IO_HIGH_CYCLES: u32 = 200;

/// The latest the answer may begin after `RST` goes to state H, in clock cycles (delay tf).
///
/// Source: ISO/IEC 7816-3:2006 §6.2.3 (Figure 2).
pub const RESET_ANSWER_MAX_CYCLES: u32 = 40_000;

/// The fewest clock cycles from the leading edge of `T0` of an Answer-to-Reset to a warm reset (12 x 372).
///
/// Source: ISO/IEC 7816-3:2006 §6.2.3.
pub const WARM_RESET_MIN_CYCLES_AFTER_T0: u32 = 4_464;

/// Whether a warm reset may be initiated: not before `TS` and `T0` have been received, nor less than
/// [`WARM_RESET_MIN_CYCLES_AFTER_T0`] after the leading edge of `T0`. `None` is that `T0` has not arrived.
///
/// Source: ISO/IEC 7816-3:2006 §6.2.3.
#[must_use]
pub const fn warm_reset_allowed(cycles_since_t0: Option<u32>) -> bool {
    matches!(cycles_since_t0, Some(n) if n >= WARM_RESET_MIN_CYCLES_AFTER_T0)
}

/// What follows a warm reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetAnswer {
    /// The answer began in time: read it.
    Proceed,
    /// It did not: deactivate.
    Deactivate,
}

/// Judges when the answer began, in clock cycles after `RST` went to state H; `None` is that none began. The
/// answer "shall begin between 400 and 40 000" cycles; the clause names an action only for the upper bound, so an
/// early answer is not refused here.
///
/// Source: ISO/IEC 7816-3:2006 §6.2.3.
#[must_use]
pub const fn judge_reset_answer(began_after: Option<u32>) -> ResetAnswer {
    match began_after {
        Some(n) if n <= RESET_ANSWER_MAX_CYCLES => ResetAnswer::Proceed,
        _ => ResetAnswer::Deactivate,
    }
}
