//! Telling CCID from ICCD. Both use class 0Bh, type 0x21 and the same 54-byte layout.

use crate::{InterfaceView, class};

/// What kind of smart card interface this is. CCID 1.1 §4.3, ICCD 1.0 §4.3.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SmartCardKind {
    /// CCID: protocol 00h with a CCID-style class descriptor. CCID 1.1 §4.3.
    Ccid,
    /// ICCD over bulk transfers: protocol 00h. ICCD 1.0 §4.3.
    IccdBulk,
    /// ICCD over control transfers, version A: protocol 01h. ICCD 1.0 §4.3.
    IccdControlA,
    /// ICCD over control transfers, version B: protocol 02h. ICCD 1.0 §4.3.
    IccdControlB,
    /// Class 0Bh/00h but neither document defines the combination.
    Unknown,
}

/// How far to trust a [`Classification`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Confidence {
    /// Decided by the protocol byte, or by a descriptor value that rules the alternative out.
    Certain,
    /// A fingerprint, not a rule either document states.
    Heuristic,
}

/// The verdict of [`classify`] with its evidence.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Classification {
    /// The verdict.
    pub kind: SmartCardKind,
    /// How far to trust it.
    pub confidence: Confidence,
    /// Why, in words.
    pub reasons: &'static [&'static str],
}

fn verdict(
    kind: SmartCardKind,
    confidence: Confidence,
    reasons: &'static [&'static str],
) -> Classification {
    Classification {
        kind,
        confidence,
        reasons,
    }
}

/// Classifies an interface (design §3.6). `None` when it is not class 0Bh, sub-class 00h.
///
/// Protocol 01h and 02h are the ICCD control-transfer versions. Protocol 00h with fewer than
/// two endpoints is `Unknown`. Protocol 00h with two or three endpoints is CCID unless the
/// class descriptor carries the ICCD fingerprint: `bMaxSlotIndex` 0, `bVoltageSupport` 01h,
/// the low word of `dwFeatures` 0840h and `bMaxCCIDBusySlots` 1, all fixed by ICCD 1.0 §5.1.
/// That fingerprint is a heuristic; neither text states a rule for telling the two apart.
#[must_use]
pub fn classify(iface: &InterfaceView<'_>) -> Option<Classification> {
    let i = &iface.interface;
    if i.class() != class::SMART_CARD || i.sub_class() != 0 {
        return None;
    }
    Some(decide(iface))
}

fn decide(iface: &InterfaceView<'_>) -> Classification {
    let i = &iface.interface;
    match i.protocol() {
        1 => verdict(
            SmartCardKind::IccdControlA,
            Confidence::Certain,
            &["interface protocol 01h is ICCD control transfers version A (ICCD 1.0 §4.3)"],
        ),
        2 => verdict(
            SmartCardKind::IccdControlB,
            Confidence::Certain,
            &["interface protocol 02h is ICCD control transfers version B (ICCD 1.0 §4.3)"],
        ),
        0 => {
            if i.num_endpoints() < 2 {
                return verdict(
                    SmartCardKind::Unknown,
                    Confidence::Certain,
                    &[
                        "protocol 00h needs two or three endpoints in CCID 1.1 §4.3",
                        "ICCD pairs zero or one endpoint with the control protocols",
                    ],
                );
            }
            match iface.smart_card() {
                Some(Ok(d)) => {
                    let f = d.features().bits() & 0xFFFF;
                    if d.max_slot_index() == 0
                        && d.voltage_support().0 == 0x01
                        && f == 0x0840
                        && d.max_busy_slots() == 1
                    {
                        verdict(
                            SmartCardKind::IccdBulk,
                            Confidence::Heuristic,
                            &["class descriptor carries the values ICCD 1.0 §5.1 fixes"],
                        )
                    } else {
                        verdict(
                            SmartCardKind::Ccid,
                            Confidence::Certain,
                            &["protocol 00h and the ICCD descriptor values are absent"],
                        )
                    }
                }
                _ => verdict(
                    SmartCardKind::Ccid,
                    Confidence::Heuristic,
                    &["protocol 00h, but no readable class descriptor to look at"],
                ),
            }
        }
        _ => verdict(
            SmartCardKind::Unknown,
            Confidence::Certain,
            &["interface protocol values other than 00h-02h are reserved (CCID 1.1 §4.3)"],
        ),
    }
}
