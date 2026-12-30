//! Which slots hold a card, kept from the Interrupt-IN messages.

use crate::proto::{HardwareErrorCode, Interrupt};

/// Bytes of a bitmap with one bit for each of the 256 slots a `bSlot` can name.
const MAP_LEN: usize = 32;

fn get(map: &[u8; MAP_LEN], slot: u8) -> bool {
    (map[usize::from(slot) / 8] >> (slot % 8)) & 1 != 0
}

fn put(map: &mut [u8; MAP_LEN], slot: u8, on: bool) {
    let bit = 1u8 << (slot % 8);
    if on {
        map[usize::from(slot) / 8] |= bit;
    } else {
        map[usize::from(slot) / 8] &= !bit;
    }
}

/// What one Interrupt-IN message changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SlotEvent {
    /// A `RDR_to_PC_NotifySlotChange`. CCID 1.1 §6.3.1.
    SlotChange(ChangedSlots),
    /// A `RDR_to_PC_HardwareError`. CCID 1.1 §6.3.2.
    HardwareError {
        /// `bSlot`.
        slot: u8,
        /// `bSeq` of the command outstanding when the error occurred; undefined when none was.
        seq: u8,
        /// `bHardwareErrorCode`, kept raw.
        code: HardwareErrorCode,
    },
}

/// The slots a `NotifySlotChange` marked as changed, with the state each was reported in.
///
/// Source: CCID 1.1 §6.3.1. A slot is listed when its "changed" bit is set, even if its current
/// state equals the state tracked before: the spec says more than one change can happen between
/// two messages, so a card that was removed and replaced reads "present, changed".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChangedSlots {
    changed: [u8; MAP_LEN],
    present: [u8; MAP_LEN],
    slots: u16,
}

impl ChangedSlots {
    /// Whether `slot` is marked as changed. A slot the reader does not have reads `false`.
    #[must_use]
    pub fn changed(&self, slot: u8) -> bool {
        u16::from(slot) < self.slots && get(&self.changed, slot)
    }

    /// The state the message reported for `slot`: `true` if an ICC is present.
    #[must_use]
    pub fn present(&self, slot: u8) -> bool {
        u16::from(slot) < self.slots && get(&self.present, slot)
    }

    /// The changed slots in ascending order, each with its reported state.
    pub fn iter(&self) -> impl Iterator<Item = (u8, bool)> + '_ {
        // `slots` is at most 256, so every index below it fits a `u8`
        (0..self.slots)
            .filter_map(|s| u8::try_from(s).ok())
            .filter(|&s| self.changed(s))
            .map(|s| (s, self.present(s)))
    }
}

/// The slots of one reader that hold a card, and the slots whose power the reader cut.
///
/// Both start empty: CCID 1.1 §6.3.1 has the host and the reader assume every slot is empty
/// after a configuration change or a resume from suspend, and the reader then reports each
/// occupied slot. [`SlotTracker::apply`] folds one Interrupt-IN message into the state.
///
/// The overcurrent flag is this crate's reading of CCID 1.1 §6.3.2, which says the reader
/// deactivates a slot with an over current condition and sends the error: the slot is marked
/// until its card changes ([`SlotEvent::SlotChange`]) or the host powers it on again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotTracker {
    slots: u16,
    present: [u8; MAP_LEN],
    overcurrent: [u8; MAP_LEN],
}

impl SlotTracker {
    /// A tracker for `slots` slots (`bMaxSlotIndex` plus one, at most 256), all empty.
    #[must_use]
    pub fn new(slots: u16) -> Self {
        Self {
            slots: slots.min(256),
            present: [0; MAP_LEN],
            overcurrent: [0; MAP_LEN],
        }
    }

    /// How many slots the reader has.
    #[must_use]
    pub fn slot_count(&self) -> u16 {
        self.slots
    }

    /// Whether the last report said an ICC is in `slot`. A slot the reader does not have, or
    /// that was never reported, is `false`.
    #[must_use]
    pub fn present(&self, slot: u8) -> bool {
        u16::from(slot) < self.slots && get(&self.present, slot)
    }

    /// Whether a hardware error with the overcurrent bit marked `slot` and nothing has cleared
    /// it since.
    #[must_use]
    pub fn overcurrent(&self, slot: u8) -> bool {
        u16::from(slot) < self.slots && get(&self.overcurrent, slot)
    }

    /// Forgets the overcurrent mark of `slot`: the host powers it on again.
    pub fn clear_overcurrent(&mut self, slot: u8) {
        put(&mut self.overcurrent, slot, false);
    }

    /// Folds one Interrupt-IN message into the state and says what it reported.
    ///
    /// A `NotifySlotChange` sets every slot to the state it reports (the least significant bit
    /// of its pair) and clears the overcurrent mark of each slot marked as changed. A
    /// `HardwareError` marks its slot when the code has the overcurrent bit. CCID 1.1 §6.3.1, §6.3.2.
    pub fn apply(&mut self, message: &Interrupt<'_>) -> SlotEvent {
        match message {
            Interrupt::NotifySlotChange(state) => {
                let mut changed = [0; MAP_LEN];
                let mut present = [0; MAP_LEN];
                for slot in (0..self.slots).filter_map(|s| u8::try_from(s).ok()) {
                    let is_present = state.present(usize::from(slot));
                    let is_changed = state.changed(usize::from(slot));
                    put(&mut self.present, slot, is_present);
                    put(&mut present, slot, is_present);
                    put(&mut changed, slot, is_changed);
                    if is_changed {
                        put(&mut self.overcurrent, slot, false);
                    }
                }
                SlotEvent::SlotChange(ChangedSlots {
                    changed,
                    present,
                    slots: self.slots,
                })
            }
            Interrupt::HardwareError { slot, seq, code } => {
                // a slot the reader does not have is marked too, and `overcurrent` hides it
                if code.overcurrent() {
                    put(&mut self.overcurrent, *slot, true);
                }
                SlotEvent::HardwareError {
                    slot: *slot,
                    seq: *seq,
                    code: *code,
                }
            }
        }
    }
}
