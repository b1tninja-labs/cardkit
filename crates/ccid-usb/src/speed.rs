//! Which `Fi` and `Di` the reader can follow the card to: the one test behind the PPS proposal and
//! the `bmFindexDindex` of `SetParameters`.

use apdu_core::{Atr, FiDi};
use usb_descriptors::Features;

use crate::ReaderInfo;

/// `bmFindexDindex` of `Fd` and `Dd`. ISO/IEC 7816-3:2006 §8.3.
pub(crate) const DEFAULT_FINDEX_DINDEX: u8 = 0x11;

/// `bmFindexDindex` of `Fd` and `Dd` for this card. `TA1` with bits 8 to 5 `0000` is `Fi` 372 with
/// an `f (max.)` of 4 MHz (ISO/IEC 7816-3:2006 §8.3 Table 7); `11h` would claim 5 MHz for it, so
/// such a card gets `01h`.
pub(crate) fn default_findex_dindex(atr: &Atr<'_>) -> u8 {
    match atr.ta1() {
        Some(ta1) if ta1 >> 4 == 0 => DEFAULT_FINDEX_DINDEX & 0x0F,
        _ => DEFAULT_FINDEX_DINDEX,
    }
}

/// The lowest clock frequency a card may be given, in kHz. ISO/IEC 7816-3:2006 §5.2.3.
const MIN_CLOCK_KHZ: u32 = 1_000;

/// What the reader can clock and send, from the class descriptor and the two class requests.
struct Limits<'a> {
    features: Features,
    default_clock_khz: [u32; 1],
    described_khz: [u32; 2],
    listed_khz: &'a [u32],
    max_rate_bps: u32,
}

impl Limits<'_> {
    /// The clocks a `SetParameters` or PPS can leave the card on. A reader without 00000010h
    /// (automatic clock change) takes another frequency only through `PC_to_RDR_Escape` (CCID 1.1
    /// §5.1, footnote 3), which this crate does not speak, so it stays at `dwDefaultClock`.
    fn clocks_khz(&self) -> &[u32] {
        if !self.features.auto_clock() {
            &self.default_clock_khz
        } else if self.listed_khz.is_empty() {
            &self.described_khz
        } else {
            self.listed_khz
        }
    }

    /// Whether the reader can run `pair` for a card whose `f (max.)` is `f_max_khz`: some clock
    /// lies between 1 MHz and `f (max.)` (ISO/IEC 7816-3:2006 §5.2.3, §8.3 Table 7) and the data
    /// rate it gives, `f * D / F` (§7.1; CCID 1.1 §1.2), rounded down, is not above the reader's
    /// highest.
    ///
    /// A reader without 00000020h (automatic baud rate change) changes its rate only through
    /// `PC_to_RDR_Escape` (CCID 1.1 §5.1, footnote 3), so only an etu of `Fd / Dd` = 372 clock
    /// cycles, the one it already uses, can be followed.
    fn can_run(&self, pair: FiDi, f_max_khz: u32) -> bool {
        if !self.features.auto_baud() && !has_default_etu(pair) {
            return false;
        }
        self.clocks_khz().iter().any(|&f| {
            // f (max.) is 20 MHz at most, so the product in hertz fits 32 bits
            (MIN_CLOCK_KHZ..=f_max_khz).contains(&f)
                && pair.bit_rate(f * 1_000) <= self.max_rate_bps
        })
    }
}

/// `F / D`, the etu in clock cycles, is that of `Fd` and `Dd`.
fn has_default_etu(pair: FiDi) -> bool {
    u32::from(pair.fi.value()) == u32::from(FiDi::DEFAULT.fi.value()) * u32::from(pair.di.value())
}

/// The etu of `a` is shorter than that of `b`: `Da / Fa > Db / Fb`.
fn faster(a: FiDi, b: FiDi) -> bool {
    u32::from(a.di.value()) * u32::from(b.fi.value())
        > u32::from(b.di.value()) * u32::from(a.fi.value())
}

/// The `bmFindexDindex` (or `PPS1`) to use for a card whose `TA1` is `ta1` and decodes to
/// `indicated`, `None` when the reader can follow it nowhere above `Fd`, `Dd`.
///
/// `TA1` itself when the reader can run it. Otherwise the pair with the shortest etu, shorter
/// than `Fd / Dd`, that the reader can run among those a PPS request may propose: "these values
/// shall be from Fd to Fi and from Dd to Di respectively", "encoded in the same way as in TA1"
/// (ISO/IEC 7816-3:2006 §9.2), so no reserved code of Tables 7 and 8. The card's `f (max.)`, the
/// one `TA1` indicates (§8.3), bounds the clock whatever `F` is proposed; `F = Fi` keeps the
/// card's code, another `F = 372` is the code `0001`. Of two pairs with the same etu the one with
/// the smaller `F` is taken.
///
/// An empty `clocks_khz` stands for `dwDefaultClock` and `dwMaximumClock`, an empty
/// `data_rates_bps` for `dwMaxDataRate` (CCID 1.1 §5.1). Only the highest rate of the list is
/// compared.
pub(crate) fn usable_findex_dindex(
    info: &ReaderInfo,
    ta1: u8,
    indicated: FiDi,
    clocks_khz: &[u32],
    data_rates_bps: &[u32],
) -> Option<u8> {
    let max_rate = data_rates_bps.iter().copied().max();
    let limits = Limits {
        features: info.features,
        default_clock_khz: [info.default_clock_khz],
        described_khz: [info.default_clock_khz, info.max_clock_khz],
        listed_khz: clocks_khz,
        max_rate_bps: max_rate.unwrap_or(info.max_data_rate_bps),
    };
    let f_max_khz = indicated.fi.f_max_khz();
    if limits.can_run(indicated, f_max_khz) {
        return Some(ta1);
    }
    let fd = FiDi::DEFAULT.fi.value();
    let mut best: Option<(u8, FiDi)> = None;
    for code in 0..=u8::MAX {
        let Ok(pair) = FiDi::from_byte(code) else {
            continue;
        };
        let f = pair.fi.value();
        let in_range =
            (fd..=indicated.fi.value()).contains(&f) && pair.di.value() <= indicated.di.value();
        // two codes mean 372: the card's own where F is Fi, otherwise the one of 5 MHz
        let its_code = if f == indicated.fi.value() {
            code >> 4 == ta1 >> 4
        } else {
            f != fd || code >> 4 == DEFAULT_FINDEX_DINDEX >> 4
        };
        if !in_range || !its_code || !faster(pair, FiDi::DEFAULT) {
            continue;
        }
        let better = best.is_none_or(|(_, held)| {
            faster(pair, held) || (!faster(held, pair) && f < held.fi.value())
        });
        if better && limits.can_run(pair, f_max_khz) {
            best = Some((code, pair));
        }
    }
    best.map(|(code, _)| code)
}

/// `TA1` of a card when it asks for something other than `Fd`, `Dd`.
pub(crate) fn non_default_ta1(atr: &Atr<'_>) -> Option<u8> {
    atr.ta1().filter(|&ta1| ta1 != DEFAULT_FINDEX_DINDEX)
}
