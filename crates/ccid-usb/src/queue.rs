//! Which slots have a command in flight, for the queued commands of `Reader::submit`.

/// Slots a CCID can have: `bSlot` is one byte. CCID 1.1 §6.1.
const SLOTS: usize = 256;

/// The commands in flight: one per slot at most (CCID 1.1 §3.1.3, "a specific slot can accept
/// only one command at a time"), each with the `bSeq` it was sent with and the time extensions
/// seen so far.
#[derive(Clone, Debug)]
pub(crate) struct InFlight {
    busy: [bool; SLOTS],
    seq: [u8; SLOTS],
    extensions: [u32; SLOTS],
    count: usize,
}

impl InFlight {
    pub(crate) fn new() -> Self {
        Self {
            busy: [false; SLOTS],
            seq: [0; SLOTS],
            extensions: [0; SLOTS],
            count: 0,
        }
    }

    /// How many slots have a command in flight.
    pub(crate) fn count(&self) -> usize {
        self.count
    }

    pub(crate) fn is_busy(&self, slot: u8) -> bool {
        self.busy[usize::from(slot)]
    }

    /// The `bSeq` of the command in flight on `slot`.
    pub(crate) fn seq_of(&self, slot: u8) -> u8 {
        self.seq[usize::from(slot)]
    }

    /// Whether a slot other than `slot` has a command in flight.
    pub(crate) fn any_other_than(&self, slot: u8) -> bool {
        self.count > usize::from(self.is_busy(slot))
    }

    /// Records a command sent to `slot` with `seq`.
    pub(crate) fn begin(&mut self, slot: u8, seq: u8) {
        let i = usize::from(slot);
        if !self.busy[i] {
            self.busy[i] = true;
            self.count += 1;
        }
        self.seq[i] = seq;
        self.extensions[i] = 0;
    }

    /// Counts one time extension for `slot`; `false` when that is more than `limit`.
    pub(crate) fn extend(&mut self, slot: u8, limit: u32) -> bool {
        let e = &mut self.extensions[usize::from(slot)];
        *e += 1;
        *e <= limit
    }

    pub(crate) fn finish(&mut self, slot: u8) {
        let i = usize::from(slot);
        if self.busy[i] {
            self.busy[i] = false;
            self.count -= 1;
        }
    }
}
