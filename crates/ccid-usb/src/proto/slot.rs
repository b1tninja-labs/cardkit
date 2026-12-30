//! The device-side rules of CCID 1.1 for one slot, as a state machine without I/O.
//!
//! Keep one [`SlotState`] per slot and give it only that slot's messages: it does not look at
//! `bSlot`. Offer each command to [`SlotState::accept`] (or ask [`SlotState::check`] without
//! recording it) and each Bulk-IN message to [`SlotState::respond`]; report what arrives by
//! other routes with [`SlotState::card_removed`], [`SlotState::deactivated`] and
//! [`SlotState::resume`].
//!
//! Not covered: the limit of `bMaxCCIDBusySlots` active slots (§3.1.3), the `CMD_ABORTED`
//! answers between a control pipe ABORT and its `PC_to_RDR_Abort` (§5.3.1), and the minimum
//! time a slot stays unpowered (§6.1.1), which needs a clock.

use crate::proto::command::{Command, CommandBody, PowerSelect};
use crate::proto::header::Seq;
use crate::proto::response::Response;
use crate::proto::status::{CommandStatus, ErrorKind, IccStatus, SlotError};

/// A rule that a command breaks in the present state of its slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleViolation {
    /// The slot is still processing a command. CCID 1.1 §3.1.3: such a command must be failed
    /// with `CMD_SLOT_BUSY`.
    SlotBusy,
    /// CCID 1.1 §6.1.1: with "automatic activation of ICC on inserting", `bPowerSelect` must
    /// be 00h in the first `PC_to_RDR_IccPowerOn` for a slot that was inactive. This carries
    /// the value found. "First" is read as first since the card was inserted or the CCID
    /// resumed, which is how the same section counts a few paragraphs on.
    FirstPowerOnNotAutomatic(PowerSelect),
    /// CCID 1.1 §6.1.1: to change the voltage of an active slot it must be powered off first.
    /// The same value again is a warm reset and is allowed.
    VoltageChangeWhileActive {
        /// The `bPowerSelect` that activated the slot.
        current: PowerSelect,
        /// The `bPowerSelect` of the refused command.
        requested: PowerSelect,
    },
}

impl RuleViolation {
    /// The `bError` value the specification names for this rule: `CMD_SLOT_BUSY` for a busy
    /// slot (CCID 1.1 §3.1.3), `None` for the two power rules, which it states as duties of
    /// the host without naming a failure.
    #[must_use]
    pub fn slot_error(self) -> Option<SlotError> {
        match self {
            RuleViolation::SlotBusy => Some(SlotError::from_kind(ErrorKind::CmdSlotBusy)),
            RuleViolation::FirstPowerOnNotAutomatic(_)
            | RuleViolation::VoltageChangeWhileActive { .. } => None,
        }
    }
}

/// The command a slot is busy with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Pending {
    seq: Seq,
    response_type: u8,
    power_select: Option<PowerSelect>,
}

/// The state of one slot. See the module documentation for how to feed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotState {
    auto_activation: bool,
    pending: Option<Pending>,
    power_on_seen: bool,
    active: bool,
    voltage: Option<PowerSelect>,
}

impl SlotState {
    /// An idle, inactive slot that has seen no `PC_to_RDR_IccPowerOn`.
    ///
    /// `auto_activation` is the "automatic activation of ICC on inserting" bit of
    /// `dwFeatures`, 00000004h (CCID 1.1 §5.1).
    #[must_use]
    pub fn new(auto_activation: bool) -> SlotState {
        SlotState {
            auto_activation,
            pending: None,
            power_on_seen: false,
            active: false,
            voltage: None,
        }
    }

    /// Whether a command is waiting for its ending response.
    #[must_use]
    pub fn is_busy(&self) -> bool {
        self.pending.is_some()
    }

    /// Whether the last response of this slot reported an active ICC.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Whether `cmd` may be sent now. Changes nothing.
    ///
    /// `PC_to_RDR_Abort` is admitted to a busy slot, being the way to free it (CCID 1.1
    /// §6.1.13).
    ///
    /// # Errors
    ///
    /// The [`RuleViolation`]; a busy slot is reported before the power rules.
    pub fn check(&self, cmd: &Command<'_>) -> Result<(), RuleViolation> {
        if self.is_busy() && cmd.body != CommandBody::Abort {
            return Err(RuleViolation::SlotBusy);
        }
        if let CommandBody::IccPowerOn { power_select } = cmd.body {
            if self.auto_activation && !self.power_on_seen && power_select != PowerSelect::Automatic
            {
                return Err(RuleViolation::FirstPowerOnNotAutomatic(power_select));
            }
            match self.voltage {
                Some(current) if current != power_select => {
                    return Err(RuleViolation::VoltageChangeWhileActive {
                        current,
                        requested: power_select,
                    });
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// [`SlotState::check`], then record `cmd` as the command the slot is busy with. A
    /// refused command changes nothing. An accepted `PC_to_RDR_Abort` replaces the pending
    /// command, whose own answers no longer count (CCID 1.1 §5.3.1: the host discards them).
    ///
    /// # Errors
    ///
    /// As [`SlotState::check`].
    pub fn accept(&mut self, cmd: &Command<'_>) -> Result<(), RuleViolation> {
        self.check(cmd)?;
        let power_select = match cmd.body {
            CommandBody::IccPowerOn { power_select } => {
                self.power_on_seen = true;
                Some(power_select)
            }
            _ => None,
        };
        self.pending = Some(Pending {
            seq: cmd.seq,
            response_type: cmd.body.response_type(),
            power_select,
        });
        Ok(())
    }

    /// Take a Bulk-IN message and return whether it ended the pending command.
    ///
    /// A message with another `bSeq` or message type is ignored. A time extension leaves the
    /// slot busy (CCID 1.1 §3.1.3), as does the reserved `bmCommandStatus` 3. The ending
    /// response's `bmICCStatus` (§6.2.6) sets whether the slot is active; "no ICC" counts as
    /// a removal.
    pub fn respond(&mut self, resp: &Response<'_>) -> bool {
        let Some(pending) = self.pending else {
            return false;
        };
        if resp.seq != pending.seq || resp.body.message_type() != pending.response_type {
            return false;
        }
        let succeeded = match resp.status.command_status() {
            CommandStatus::Ok => true,
            CommandStatus::Failed => false,
            CommandStatus::TimeExtension | CommandStatus::Rfu => return false,
        };
        self.pending = None;
        match resp.status.icc_status() {
            IccStatus::PresentActive => {
                self.active = true;
                if succeeded && pending.power_select.is_some() {
                    self.voltage = pending.power_select;
                }
            }
            IccStatus::PresentInactive => self.deactivated(),
            IccStatus::NoIcc => self.card_removed(),
            IccStatus::Rfu => {}
        }
        true
    }

    /// The card left the slot (for example `RDR_to_PC_NotifySlotChange`, §6.3.1). A pending
    /// command stays pending until its response arrives.
    pub fn card_removed(&mut self) {
        self.deactivated();
        self.power_on_seen = false;
    }

    /// The device powered the slot off by itself, for example on overcurrent (§6.3.2).
    pub fn deactivated(&mut self) {
        self.active = false;
        self.voltage = None;
    }

    /// The CCID resumed from suspend: start again as for a new slot (CCID 1.1 §6.1.1, §6.3.1).
    pub fn resume(&mut self) {
        *self = SlotState::new(self.auto_activation);
    }
}
