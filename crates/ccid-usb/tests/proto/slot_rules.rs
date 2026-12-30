//! Device-side slot rules, CCID 1.1 §3.1.3, §5.3.1 and §6.1.1. Every message here is
//! constructed.

use ccid_usb::proto::{
    ClockStatus, Command, CommandBody, CommandStatus, ErrorKind, IccStatus, PowerSelect, Response,
    ResponseBody, RuleViolation, SlotError, SlotState, SlotStatus,
};

fn cmd(seq: u8, body: CommandBody<'static>) -> Command<'static> {
    Command { slot: 0, seq, body }
}

fn power_on(seq: u8, power_select: PowerSelect) -> Command<'static> {
    cmd(seq, CommandBody::IccPowerOn { power_select })
}

fn status(icc: IccStatus, cs: CommandStatus) -> SlotStatus {
    SlotStatus::new(icc, cs)
}

fn data_block(seq: u8, icc: IccStatus, cs: CommandStatus) -> Response<'static> {
    Response {
        slot: 0,
        seq,
        status: status(icc, cs),
        error: SlotError(0),
        body: ResponseBody::DataBlock {
            chain_parameter: 0,
            data: &[],
        },
    }
}

fn slot_status(seq: u8, icc: IccStatus) -> Response<'static> {
    Response {
        slot: 0,
        seq,
        status: status(icc, CommandStatus::Ok),
        error: SlotError(0),
        body: ResponseBody::SlotStatus {
            clock_status: ClockStatus::Running,
        },
    }
}

/// A slot powered on with `select` and answered without error.
fn active(select: PowerSelect) -> SlotState {
    let mut s = SlotState::new(false);
    s.accept(&power_on(1, select)).unwrap();
    assert!(s.respond(&data_block(1, IccStatus::PresentActive, CommandStatus::Ok)));
    s
}

#[test]
fn a_command_to_a_busy_slot_is_refused_with_cmd_slot_busy() {
    let mut s = SlotState::new(false);
    s.accept(&cmd(1, CommandBody::GetSlotStatus)).unwrap();
    assert!(s.is_busy());
    let second = cmd(2, CommandBody::GetParameters);
    assert_eq!(s.check(&second), Err(RuleViolation::SlotBusy));
    assert_eq!(s.accept(&second), Err(RuleViolation::SlotBusy));
    assert_eq!(
        RuleViolation::SlotBusy.slot_error().map(SlotError::kind),
        Some(ErrorKind::CmdSlotBusy)
    );
    // The refused command did not replace the pending one.
    assert!(!s.respond(&slot_status(2, IccStatus::NoIcc)));
    assert!(s.respond(&slot_status(1, IccStatus::NoIcc)));
    assert!(!s.is_busy());
    assert_eq!(s.accept(&second), Ok(()));
}

#[test]
fn a_time_extension_does_not_end_the_command() {
    let mut s = active(PowerSelect::Automatic);
    s.accept(&power_on(2, PowerSelect::Automatic)).unwrap();
    assert!(!s.respond(&data_block(
        2,
        IccStatus::PresentActive,
        CommandStatus::TimeExtension
    )));
    assert!(s.is_busy());
    assert!(s.respond(&data_block(2, IccStatus::PresentActive, CommandStatus::Ok)));
    assert!(!s.is_busy());
}

#[test]
fn only_the_response_type_and_seq_of_the_pending_command_end_it() {
    let mut s = SlotState::new(false);
    s.accept(&cmd(7, CommandBody::GetSlotStatus)).unwrap();
    // right seq, wrong message type
    assert!(!s.respond(&data_block(7, IccStatus::NoIcc, CommandStatus::Ok)));
    // right type, wrong seq
    assert!(!s.respond(&slot_status(8, IccStatus::NoIcc)));
    assert!(s.is_busy());
    assert!(s.respond(&slot_status(7, IccStatus::NoIcc)));
    // nothing is pending any more
    assert!(!s.respond(&slot_status(7, IccStatus::NoIcc)));
}

#[test]
fn abort_is_admitted_to_a_busy_slot_and_takes_its_place() {
    let mut s = SlotState::new(false);
    s.accept(&power_on(1, PowerSelect::Automatic)).unwrap();
    assert_eq!(s.accept(&cmd(2, CommandBody::Abort)), Ok(()));
    // the aborted command's answer no longer ends anything
    assert!(!s.respond(&data_block(
        1,
        IccStatus::PresentInactive,
        CommandStatus::Failed
    )));
    assert!(s.is_busy());
    assert!(s.respond(&slot_status(2, IccStatus::PresentInactive)));
    assert!(!s.is_busy());
}

#[test]
fn automatic_activation_requires_00h_in_the_first_power_on() {
    let first = power_on(1, PowerSelect::V5_0);
    assert_eq!(
        SlotState::new(true).check(&first),
        Err(RuleViolation::FirstPowerOnNotAutomatic(PowerSelect::V5_0))
    );
    assert_eq!(
        RuleViolation::FirstPowerOnNotAutomatic(PowerSelect::V5_0).slot_error(),
        None
    );
    // without the feature any value is allowed
    assert_eq!(SlotState::new(false).check(&first), Ok(()));
    assert_eq!(
        SlotState::new(true).check(&power_on(1, PowerSelect::Automatic)),
        Ok(())
    );
}

#[test]
fn only_the_first_power_on_since_insertion_or_resume_is_bound_to_00h() {
    let mut s = SlotState::new(true);
    s.accept(&power_on(1, PowerSelect::Automatic)).unwrap();
    s.respond(&data_block(1, IccStatus::PresentActive, CommandStatus::Ok));
    s.accept(&cmd(2, CommandBody::IccPowerOff)).unwrap();
    s.respond(&slot_status(2, IccStatus::PresentInactive));
    assert_eq!(s.check(&power_on(3, PowerSelect::V3_0)), Ok(()));

    let mut removed = s.clone();
    removed.card_removed();
    let mut resumed = s.clone();
    resumed.resume();
    for mut st in [removed, resumed] {
        assert_eq!(
            st.accept(&power_on(3, PowerSelect::V3_0)),
            Err(RuleViolation::FirstPowerOnNotAutomatic(PowerSelect::V3_0))
        );
    }
}

#[test]
fn a_response_reporting_no_icc_counts_as_removal() {
    let mut s = SlotState::new(true);
    s.accept(&power_on(1, PowerSelect::Automatic)).unwrap();
    s.respond(&data_block(1, IccStatus::PresentActive, CommandStatus::Ok));
    s.accept(&cmd(2, CommandBody::GetSlotStatus)).unwrap();
    s.respond(&slot_status(2, IccStatus::NoIcc));
    assert!(!s.is_active());
    assert_eq!(
        s.check(&power_on(3, PowerSelect::V1_8)),
        Err(RuleViolation::FirstPowerOnNotAutomatic(PowerSelect::V1_8))
    );
}

#[test]
fn an_active_slot_keeps_its_voltage_until_powered_off() {
    let mut s = active(PowerSelect::V3_0);
    assert!(s.is_active());
    assert_eq!(
        s.check(&power_on(2, PowerSelect::V5_0)),
        Err(RuleViolation::VoltageChangeWhileActive {
            current: PowerSelect::V3_0,
            requested: PowerSelect::V5_0,
        })
    );
    // the same value is a warm reset
    assert_eq!(s.check(&power_on(2, PowerSelect::V3_0)), Ok(()));
    s.accept(&cmd(3, CommandBody::IccPowerOff)).unwrap();
    s.respond(&slot_status(3, IccStatus::PresentInactive));
    assert!(!s.is_active());
    assert_eq!(s.check(&power_on(4, PowerSelect::V5_0)), Ok(()));
}

#[test]
fn a_failed_power_on_leaves_the_slot_inactive() {
    let mut s = SlotState::new(false);
    s.accept(&power_on(1, PowerSelect::V5_0)).unwrap();
    s.respond(&data_block(
        1,
        IccStatus::PresentInactive,
        CommandStatus::Failed,
    ));
    assert!(!s.is_active());
    assert_eq!(s.check(&power_on(2, PowerSelect::V3_0)), Ok(()));
}

#[test]
fn a_failed_power_on_of_an_active_slot_keeps_the_applied_voltage() {
    let mut s = active(PowerSelect::V3_0);
    s.accept(&power_on(2, PowerSelect::V3_0)).unwrap();
    s.respond(&data_block(
        2,
        IccStatus::PresentActive,
        CommandStatus::Failed,
    ));
    assert!(s.check(&power_on(3, PowerSelect::V5_0)).is_err());
}

#[test]
fn deactivation_by_the_device_allows_a_new_voltage() {
    let mut s = active(PowerSelect::V3_0);
    s.deactivated();
    assert!(!s.is_active());
    assert_eq!(s.check(&power_on(2, PowerSelect::V5_0)), Ok(()));
}

#[test]
fn a_busy_slot_is_reported_before_a_power_rule_and_resume_frees_it() {
    let mut s = SlotState::new(true);
    s.accept(&cmd(1, CommandBody::GetSlotStatus)).unwrap();
    assert_eq!(
        s.check(&power_on(2, PowerSelect::V5_0)),
        Err(RuleViolation::SlotBusy)
    );
    s.resume();
    assert!(!s.is_busy());
}

#[test]
fn a_failed_power_on_records_no_voltage() {
    let mut s = SlotState::new(false);
    s.accept(&power_on(1, PowerSelect::V5_0)).unwrap();
    s.respond(&data_block(
        1,
        IccStatus::PresentActive,
        CommandStatus::Failed,
    ));
    assert_eq!(s.check(&power_on(2, PowerSelect::V3_0)), Ok(()));
}
