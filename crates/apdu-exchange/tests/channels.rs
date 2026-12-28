//! The opt-in record of open logical channels, ISO/IEC 7816-4:2005 §5.1.1.2, §7.1.1, §7.1.2.
//! Every command and response here is `constructed`.

mod common;

use apdu_core::{CardCapabilities, Command, ManageChannel, Response};
use apdu_exchange::{
    Buffers, Capabilities, ChannelNotOpen, Error, LogicalChannels, OpenRefused, Oversize, Policy,
    exchange_tracked,
};
use common::{Mock, MockError, Reply, h, ok, run};

/// `command` through `exchange_tracked`, recording in `channels`; returns the status word.
fn send(
    channels: &mut LogicalChannels,
    mock: &mut Mock,
    command: &Command<'_>,
) -> Result<u16, Error<MockError>> {
    let (mut tx, mut rx, mut out) = ([0u8; 600], [0u8; 600], [0u8; 600]);
    exchange_tracked(
        channels,
        mock,
        command,
        &Policy::DEFAULT,
        Buffers {
            command: &mut tx,
            response: &mut rx,
        },
        &mut out,
    )
    .map(|r| u16::from(r.status))
}

fn card(steps: &[(&str, &str)]) -> Mock {
    Mock::new(
        Capabilities::SHORT_APDU,
        steps.iter().map(|(c, r)| (h(c), ok(h(r)))).collect(),
    )
}

fn read(cla: u8) -> Command<'static> {
    Command::new(cla, 0xB0, 0, 0).with_le(1)
}

fn manage(form: ManageChannel, cla: u8) -> Command<'static> {
    form.command(cla).unwrap()
}

/// Feeds one command and its response bytes to the record.
fn record(channels: &mut LogicalChannels, command: &Command<'_>, response: &str) {
    let wire = h(response);
    channels.record(command, &Response::parse(&wire).unwrap());
}

fn open_channels(channels: LogicalChannels) -> Vec<u8> {
    (0..=255).filter(|&n| channels.is_open(n)).collect()
}

fn with_open(numbers: &[u8]) -> LogicalChannels {
    let mut channels = LogicalChannels::new();
    for &n in numbers {
        channels.mark_open(n);
    }
    channels
}

#[test]
fn a_command_on_a_channel_never_opened_is_refused_and_nothing_is_sent() {
    let mut channels = LogicalChannels::new();
    let mut mock = card(&[]);
    for (cla, channel) in [(0x01, 1), (0x40, 4), (0x4F, 19), (0x72, 6)] {
        let result = send(&mut channels, &mut mock, &read(cla));
        assert_eq!(result, Err(Error::ChannelNotOpen { channel }), "{cla:02X}");
    }
}

#[test]
fn the_basic_channel_and_classes_without_a_channel_are_never_refused() {
    let channels = LogicalChannels::new();
    for cla in [0x00, 0x0C, 0x10, 0x20, 0x81, 0xFF] {
        assert_eq!(channels.check(&read(cla)), Ok(()), "{cla:02X}");
    }
}

#[test]
fn a_card_assigned_channel_is_open_until_it_is_closed() {
    let mut channels = LogicalChannels::new();
    let mut mock = card(&[
        ("00 70 00 00 01", "02 90 00"),
        ("02 B0 00 00 01", "AA 90 00"),
        ("02 70 80 00", "90 00"),
    ]);
    let open = manage(ManageChannel::OpenAssigned, 0x00);
    assert_eq!(send(&mut channels, &mut mock, &open), Ok(0x9000));
    assert_eq!(open_channels(channels), [0, 2]);
    assert_eq!(send(&mut channels, &mut mock, &read(0x02)), Ok(0x9000));
    let close = manage(ManageChannel::CloseClaChannel, 0x02);
    assert_eq!(send(&mut channels, &mut mock, &close), Ok(0x9000));
    assert_eq!(
        send(&mut channels, &mut mock, &read(0x02)),
        Err(Error::ChannelNotOpen { channel: 2 })
    );
    mock.done();
}

#[test]
fn a_numbered_channel_is_opened_and_closed_by_p2() {
    let mut channels = LogicalChannels::new();
    let mut mock = card(&[
        ("00 70 00 05", "90 00"),
        ("41 B0 00 00 01", "AA 90 00"),
        ("00 70 80 05", "90 00"),
    ]);
    let open = manage(ManageChannel::Open(5), 0x00);
    assert_eq!(send(&mut channels, &mut mock, &open), Ok(0x9000));
    assert_eq!(open_channels(channels), [0, 5]);
    assert_eq!(send(&mut channels, &mut mock, &read(0x41)), Ok(0x9000));
    let close = manage(ManageChannel::Close(5), 0x00);
    assert_eq!(send(&mut channels, &mut mock, &close), Ok(0x9000));
    assert_eq!(open_channels(channels), [0]);
    assert_eq!(
        send(&mut channels, &mut mock, &read(0x41)),
        Err(Error::ChannelNotOpen { channel: 5 })
    );
    mock.done();
}

#[test]
fn select_opens_the_channel_in_its_class_byte() {
    let mut channels = LogicalChannels::new();
    let mut mock = card(&[
        ("03 A4 04 00 01 A0", "90 00"),
        ("03 B0 00 00 01", "AA 90 00"),
    ]);
    let select = Command::new(0x03, 0xA4, 0x04, 0x00).with_data(&[0xA0]);
    assert_eq!(send(&mut channels, &mut mock, &select), Ok(0x9000));
    assert_eq!(open_channels(channels), [0, 3]);
    assert_eq!(send(&mut channels, &mut mock, &read(0x03)), Ok(0x9000));
    mock.done();
}

#[test]
fn a_select_that_is_not_completed_opens_nothing() {
    let select = Command::new(0x01, 0xA4, 0x04, 0x00);
    let mut channels = LogicalChannels::new();
    record(&mut channels, &select, "6A 82");
    record(&mut channels, &select, "68 81");
    // Not the last command of a chain: 9000 says "completed so far" (§5.1.1.1).
    record(
        &mut channels,
        &Command::new(0x11, 0xA4, 0x04, 0x00),
        "90 00",
    );
    assert_eq!(open_channels(channels), [0]);
    // A warning is a completion (§5.1.3, Figure 1).
    record(&mut channels, &select, "62 83");
    assert_eq!(open_channels(channels), [0, 1]);
}

#[test]
fn a_refused_manage_channel_changes_nothing() {
    let mut channels = with_open(&[1]);
    record(
        &mut channels,
        &manage(ManageChannel::Open(2), 0x00),
        "6A 81",
    );
    record(
        &mut channels,
        &manage(ManageChannel::Close(1), 0x00),
        "69 82",
    );
    record(
        &mut channels,
        &manage(ManageChannel::CloseClaChannel, 0x01),
        "68 81",
    );
    record(
        &mut channels,
        &manage(ManageChannel::OpenAssigned, 0x00),
        "03 6A 81",
    );
    assert_eq!(open_channels(channels), [0, 1]);
}

#[test]
fn an_assigned_number_that_cannot_be_read_is_left_to_the_caller() {
    let mut channels = LogicalChannels::new();
    let open = manage(ManageChannel::OpenAssigned, 0x00);
    for wire in ["90 00", "00 90 00", "14 90 00", "01 02 90 00"] {
        record(&mut channels, &open, wire);
    }
    assert_eq!(open_channels(channels), [0]);
}

#[test]
fn closing_the_basic_channel_by_any_route_leaves_it_open() {
    let mut channels = LogicalChannels::new();
    record(
        &mut channels,
        &Command::new(0x00, 0x70, 0x80, 0x00),
        "90 00",
    );
    channels.mark_closed(0);
    assert_eq!(open_channels(channels), [0]);
}

#[test]
fn reserved_p1_p2_and_classes_without_a_channel_record_nothing() {
    let mut channels = with_open(&[1]);
    record(
        &mut channels,
        &Command::new(0x00, 0x70, 0x00, 0x14),
        "90 00",
    );
    record(
        &mut channels,
        &Command::new(0x00, 0x70, 0x81, 0x01),
        "90 00",
    );
    record(
        &mut channels,
        &Command::new(0x01, 0x70, 0x01, 0x00),
        "90 00",
    );
    record(
        &mut channels,
        &Command::new(0x80, 0x70, 0x00, 0x02),
        "90 00",
    );
    record(
        &mut channels,
        &Command::new(0x80, 0xA4, 0x04, 0x00),
        "90 00",
    );
    record(
        &mut channels,
        &Command::new(0x00, 0xB0, 0x00, 0x02),
        "90 00",
    );
    assert_eq!(open_channels(channels), [0, 1]);
}

#[test]
fn manage_channel_from_a_channel_that_is_not_open_is_refused() {
    let channels = LogicalChannels::new();
    assert_eq!(
        channels.check(&manage(ManageChannel::OpenAssigned, 0x01)),
        Err(ChannelNotOpen { channel: 1 })
    );
    // Closing a channel that is not open, named by P2 from the basic one: the standard does not say
    // what happens, so it goes to the card.
    assert_eq!(
        channels.check(&manage(ManageChannel::Close(1), 0x00)),
        Ok(())
    );
}

#[test]
fn reset_and_marks() {
    let mut channels = with_open(&[1, 19, 20, 255]);
    assert_eq!(open_channels(channels), [0, 1, 19]);
    // A number with no channel leaves no trace at all.
    assert_eq!(with_open(&[20]), LogicalChannels::new());
    channels.mark_closed(19);
    channels.mark_closed(20);
    assert_eq!(open_channels(channels), [0, 1]);
    channels.reset();
    assert_eq!(channels, LogicalChannels::default());
    assert_eq!(open_channels(channels), [0]);
}

#[test]
fn a_transport_failure_changes_nothing() {
    let mut channels = with_open(&[1]);
    let mut mock = Mock::new(
        Capabilities::SHORT_APDU,
        vec![(h("00 70 80 01"), Reply::Fail(MockError(9)))],
    );
    let close = manage(ManageChannel::Close(1), 0x00);
    assert_eq!(
        send(&mut channels, &mut mock, &close),
        Err(Error::Transport(MockError(9)))
    );
    assert_eq!(open_channels(channels), [0, 1]);
    mock.done();
}

#[test]
fn the_policy_limit_still_applies_to_a_tracked_exchange() {
    let mut channels = with_open(&[1]);
    let (mut tx, mut rx, mut out) = ([0u8; 16], [0u8; 16], [0u8; 4]);
    let mut mock = card(&[]);
    let policy = Policy::DEFAULT.with_channels(apdu_core::ChannelSupport::BasicOnly);
    let result = exchange_tracked(
        &mut channels,
        &mut mock,
        &read(0x01),
        &policy,
        Buffers {
            command: &mut tx,
            response: &mut rx,
        },
        &mut out,
    );
    assert_eq!(result, Err(Error::LogicalChannelNotAllowed { channel: 1 }));
}

#[test]
fn plain_exchange_keeps_no_record_and_sends_any_channel() {
    // A caller that manages channels itself: nothing was opened through this crate.
    let mut mock = card(&[("02 B0 00 00 01", "AA 90 00")]);
    let out = run(&mut mock, &read(0x02), &Policy::DEFAULT, 4).unwrap();
    assert_eq!(out, (vec![0xAA], 0x9000));
}

#[test]
fn the_record_takes_the_commands_own_status_not_get_responses() {
    // 61xx says the SELECT was completed; the GET RESPONSE that fails afterwards does not undo it.
    let mut channels = LogicalChannels::new();
    let mut mock = card(&[
        ("01 A4 04 00 01 A0 00", "61 02"),
        ("01 C0 00 00 02", "6F 00"),
    ]);
    let select = Command::new(0x01, 0xA4, 0x04, 0x00)
        .with_data(&[0xA0])
        .with_le(256);
    assert_eq!(send(&mut channels, &mut mock, &select), Ok(0x6F00));
    assert_eq!(open_channels(channels), [0, 1]);
    mock.done();
}

#[test]
fn a_completed_command_is_recorded_even_when_get_response_fails() {
    let mut channels = LogicalChannels::new();
    let mut mock = Mock::new(
        Capabilities::SHORT_APDU,
        vec![
            (h("01 A4 04 00 00"), ok(h("61 02"))),
            (h("01 C0 00 00 02"), Reply::Fail(MockError(3))),
        ],
    );
    let select = Command::new(0x01, 0xA4, 0x04, 0x00).with_le(256);
    assert_eq!(
        send(&mut channels, &mut mock, &select),
        Err(Error::Transport(MockError(3)))
    );
    assert_eq!(open_channels(channels), [0, 1]);
    mock.done();
}

#[test]
fn an_assigned_number_fetched_by_get_response_is_recorded() {
    let mut channels = LogicalChannels::new();
    let mut mock = card(&[("00 70 00 00 01", "61 01"), ("00 C0 00 00 01", "02 90 00")]);
    let open = manage(ManageChannel::OpenAssigned, 0x00);
    assert_eq!(send(&mut channels, &mut mock, &open), Ok(0x9000));
    assert_eq!(open_channels(channels), [0, 2]);
    mock.done();
}

/// A SELECT on channel 1 with eight data bytes, too long for a transport that takes ten in all, so
/// it is split; the first piece is answered by a warning, which ends the split.
fn split_stopped_early(policy: &Policy, first_piece: &str) {
    let mut channels = LogicalChannels::new();
    let mut mock = Mock::new(
        Capabilities::SHORT_APDU.with_max_command(10),
        vec![(h(first_piece), ok(h("63 00")))],
    );
    let data = [1, 2, 3, 4, 5, 6, 7, 8];
    let select = Command::new(0x01, 0xA4, 0x04, 0x00).with_data(&data);
    let (mut tx, mut rx, mut out) = ([0u8; 32], [0u8; 32], [0u8; 4]);
    let result = exchange_tracked(
        &mut channels,
        &mut mock,
        &select,
        policy,
        Buffers {
            command: &mut tx,
            response: &mut rx,
        },
        &mut out,
    )
    .map(|r| u16::from(r.status));
    assert_eq!(result, Ok(0x6300));
    assert_eq!(open_channels(channels), [0]);
    mock.done();
}

#[test]
fn a_chain_that_stops_early_records_nothing() {
    split_stopped_early(&Policy::DEFAULT, "11 A4 04 00 04 01 02 03 04");
}

#[test]
fn an_envelope_string_that_stops_early_records_nothing() {
    split_stopped_early(
        &Policy::DEFAULT.with_oversize(Oversize::Envelope),
        "01 C2 00 00 04 01 A4 04 00",
    );
}

#[test]
fn a_split_whose_last_piece_is_completed_is_recorded() {
    let mut channels = LogicalChannels::new();
    let mut mock = Mock::new(
        Capabilities::SHORT_APDU.with_max_command(10),
        vec![
            (h("11 A4 04 00 04 01 02 03 04"), ok(h("90 00"))),
            (h("01 A4 04 00 04 05 06 07 08"), ok(h("62 83"))),
        ],
    );
    let data = [1, 2, 3, 4, 5, 6, 7, 8];
    let select = Command::new(0x01, 0xA4, 0x04, 0x00).with_data(&data);
    assert_eq!(send(&mut channels, &mut mock, &select), Ok(0x6283));
    assert_eq!(open_channels(channels), [0, 1]);
    mock.done();
}

// A record held to the card's statements. Third software function tables, all constructed: `1x` is
// assignment by the card, `0x08` by the interface device, the low three bits the number less one.

const fn table(third_table: u8) -> CardCapabilities {
    CardCapabilities { third_table }
}

fn select(cla: u8) -> Command<'static> {
    Command::new(cla, 0xA4, 0x04, 0x00)
}

fn holding(third_table: u8, open: &[u8]) -> LogicalChannels {
    let mut channels = LogicalChannels::for_card(table(third_table));
    for &n in open {
        channels.mark_open(n);
    }
    channels
}

#[test]
fn no_more_channels_are_opened_than_the_card_indicates() {
    // Three channels, the basic one included, either side assigning.
    let channels = holding(0x1A, &[1, 2]);
    let full = Err(OpenRefused::Full { maximum: 3 });
    assert_eq!(channels.check_opening(&select(0x03)), full);
    assert_eq!(
        channels.check_opening(&manage(ManageChannel::Open(3), 0x00)),
        full
    );
    assert_eq!(
        channels.check_opening(&manage(ManageChannel::OpenAssigned, 0x00)),
        full
    );
    // What opens nothing new goes to the card.
    for command in [
        select(0x02),
        manage(ManageChannel::Open(2), 0x00),
        manage(ManageChannel::Close(1), 0x00),
        read(0x00),
        select(0x80),
    ] {
        assert_eq!(channels.check_opening(&command), Ok(()), "{command:?}");
    }
    // One fewer open: room again.
    let channels = holding(0x1A, &[1]);
    assert_eq!(channels.check_opening(&select(0x03)), Ok(()));
    assert_eq!(
        channels.check_opening(&manage(ManageChannel::OpenAssigned, 0x00)),
        Ok(())
    );
}

#[test]
fn four_channels_or_fewer_leave_only_the_numbers_of_table_2() {
    for third_table in [0x19, 0x1B] {
        let channels = holding(third_table, &[]);
        let outside = Err(OpenRefused::OutsideFirstInterindustry { channel: 4 });
        assert_eq!(
            channels.check_opening(&manage(ManageChannel::Open(4), 0x00)),
            outside
        );
        assert_eq!(channels.check_opening(&select(0x40)), outside);
        assert_eq!(
            channels.check_opening(&manage(ManageChannel::Open(3), 0x00)),
            Ok(())
        );
    }
    // Five: the numbers are not bounded, only how many are open.
    let channels = holding(0x1C, &[]);
    assert_eq!(
        channels.check_opening(&manage(ManageChannel::Open(19), 0x00)),
        Ok(())
    );
    // Eight or more bounds nothing.
    let channels = holding(0x1F, &(1..19).collect::<Vec<_>>());
    assert_eq!(channels.check_opening(&select(0x4F)), Ok(()));
    let channels = holding(0x1F, &(1..20).collect::<Vec<_>>());
    assert_eq!(
        channels.check_opening(&manage(ManageChannel::OpenAssigned, 0x00)),
        Ok(())
    );
}

#[test]
fn a_card_with_no_logical_channel_opens_none() {
    // Both assignment bits clear, whatever the number says; and no table at all.
    for channels in [
        LogicalChannels::for_card(table(0x07)),
        LogicalChannels::from_sources(None, None),
    ] {
        for command in [
            select(0x01),
            manage(ManageChannel::Open(1), 0x00),
            manage(ManageChannel::OpenAssigned, 0x00),
        ] {
            assert_eq!(
                channels.check_opening(&command),
                Err(OpenRefused::Full { maximum: 1 }),
                "{command:?}"
            );
        }
        assert_eq!(channels.check_opening(&select(0x00)), Ok(()));
    }
}

#[test]
fn manage_channel_keeps_to_the_assignment_the_card_states() {
    let numbered = manage(ManageChannel::Open(1), 0x00);
    let assigned = manage(ManageChannel::OpenAssigned, 0x00);
    let by_card = holding(0x13, &[]);
    assert_eq!(by_card.check_opening(&assigned), Ok(()));
    assert_eq!(
        by_card.check_opening(&numbered),
        Err(OpenRefused::NotAssignedByInterfaceDevice { channel: 1 })
    );
    // SELECT is not held to the assignment bits.
    assert_eq!(by_card.check_opening(&select(0x01)), Ok(()));
    let by_device = holding(0x0B, &[]);
    assert_eq!(by_device.check_opening(&numbered), Ok(()));
    assert_eq!(
        by_device.check_opening(&assigned),
        Err(OpenRefused::NotAssignedByCard)
    );
}

#[test]
fn two_places_refuse_only_what_neither_allows() {
    // By the card with two channels in one place, by the interface device with three in the other.
    for (historical, ef_atr) in [(0x11, 0x0A), (0x0A, 0x11)] {
        let mut channels =
            LogicalChannels::from_sources(Some(table(historical)), Some(table(ef_atr)));
        channels.mark_open(1);
        assert_eq!(
            channels.check_opening(&manage(ManageChannel::Open(2), 0x00)),
            Ok(())
        );
        assert_eq!(
            channels.check_opening(&manage(ManageChannel::OpenAssigned, 0x00)),
            Ok(())
        );
        channels.mark_open(2);
        assert_eq!(
            channels.check_opening(&select(0x03)),
            Err(OpenRefused::Full { maximum: 3 })
        );
    }
    let ef_atr_only = LogicalChannels::from_sources(None, Some(table(0x1A)));
    assert_eq!(ef_atr_only, LogicalChannels::for_card(table(0x1A)));
}

#[test]
fn a_record_without_statements_refuses_no_opening() {
    // All twenty open: the card answers what comes next.
    let channels = with_open(&(1..20).collect::<Vec<_>>());
    for command in [
        select(0x4F),
        manage(ManageChannel::Open(19), 0x00),
        manage(ManageChannel::OpenAssigned, 0x00),
    ] {
        assert_eq!(channels.check_opening(&command), Ok(()), "{command:?}");
    }
}

#[test]
fn a_tracked_exchange_sends_nothing_for_a_refused_opening() {
    let mut channels = LogicalChannels::for_card(table(0x19));
    let mut mock = card(&[("00 70 00 00 01", "01 90 00")]);
    let open = manage(ManageChannel::OpenAssigned, 0x00);
    assert_eq!(send(&mut channels, &mut mock, &open), Ok(0x9000));
    assert_eq!(
        send(&mut channels, &mut mock, &open),
        Err(Error::ChannelOpenRefused(OpenRefused::Full { maximum: 2 }))
    );
    mock.done();
}

#[test]
fn reset_keeps_what_the_card_states() {
    let mut channels = holding(0x19, &[1]);
    channels.reset();
    assert_eq!(channels, LogicalChannels::for_card(table(0x19)));
    assert_eq!(open_channels(channels), [0]);
}
