//! The card side of logical channels, ISO/IEC 7816-4:2005 §5.1.1.2 and §7.1.2. Every command is
//! constructed from Table 41; the channel table here keeps a number, `constructed` to show which
//! channel a new one was made from.

use apdu_core::{
    CardCapabilities, CardChannels, ChannelSupport, Class, Command, MaxChannels, StatusWord,
    channel_capability_bits, on_basic_channel,
};

type Table = CardChannels<u8, 4>;

/// What a new channel keeps: 100 from the basic channel, else one more than the issuer's.
fn fork(from: Option<&u8>) -> u8 {
    from.map_or(100, |n| n + 1)
}

fn manage(
    table: &mut Table,
    cla: u8,
    p1: u8,
    p2: u8,
    le: Option<u32>,
) -> Result<(Option<u8>, u16), u16> {
    let mut command = Command::new(cla, 0x70, p1, p2);
    command.le = le;
    table
        .manage(&command, fork)
        .map(|a| (a.assigned, a.status.0))
        .map_err(|s| s.0)
}

fn open(table: Table) -> Vec<u8> {
    (0..=255).filter(|&n| table.is_open(n)).collect()
}

#[test]
fn only_the_basic_channel_is_open_at_first_and_after_a_reset() {
    let mut table = Table::new(7);
    assert_eq!(open(table), [0]);
    assert_eq!(table.get(0), Some(&7));
    assert_eq!(table.get(1), None);
    assert_eq!(manage(&mut table, 0x00, 0, 2, None), Ok((None, 0x9000)));
    table.reset(9);
    assert_eq!(open(table), [0]);
    assert_eq!(table.get(0), Some(&9));
}

#[test]
fn the_card_assigns_the_lowest_free_channel_and_6a81_when_none_is_left() {
    let mut table = Table::new(7);
    for n in 1..4 {
        assert_eq!(
            manage(&mut table, 0x00, 0, 0, Some(1)),
            Ok((Some(n), 0x9000))
        );
    }
    assert_eq!(manage(&mut table, 0x00, 0, 0, Some(1)), Err(0x6A81));
    assert_eq!(manage(&mut table, 0x00, 0x80, 2, None), Ok((None, 0x9000)));
    assert_eq!(
        manage(&mut table, 0x00, 0, 0, Some(1)),
        Ok((Some(2), 0x9000))
    );
}

#[test]
fn a_channel_opened_from_another_is_made_from_it() {
    let mut table = Table::new(7);
    assert_eq!(manage(&mut table, 0x00, 0, 1, None), Ok((None, 0x9000)));
    // From the basic channel the card's default, not what the basic channel keeps.
    assert_eq!(table.get(1), Some(&100));
    assert_eq!(manage(&mut table, 0x01, 0, 2, None), Ok((None, 0x9000)));
    assert_eq!(table.get(2), Some(&101));
}

#[test]
fn numbers_the_card_does_not_have_are_6881_or_reserved() {
    let mut table = Table::new(7);
    for (p1, p2, want) in [
        (0x00, 4, 0x6881),
        (0x80, 4, 0x6881),
        (0x00, 19, 0x6881),
        (0x00, 20, 0x6A86),
        (0x80, 20, 0x6A86),
        (0x40, 0, 0x6A86),
        (0x01, 1, 0x6A86),
    ] {
        assert_eq!(
            manage(&mut table, 0x00, p1, p2, None),
            Err(want),
            "{p1:02X} {p2:02X}"
        );
    }
    assert_eq!(table.check(4, true), Err(StatusWord(0x6881)));
    assert_eq!(table.open_by_select(4, 1), None);
    assert_eq!(open(table), [0]);
}

#[test]
fn a_command_on_a_channel_not_open_is_refused_except_select() {
    let mut table = Table::new(7);
    assert_eq!(table.check(0, false), Ok(()));
    assert_eq!(table.check(1, false), Err(StatusWord(0x6881)));
    assert_eq!(table.check(1, true), Ok(()));
    assert_eq!(manage(&mut table, 0x01, 0, 2, None), Err(0x6881));
    assert_eq!(table.open_by_select(1, 5), Some(&mut 5));
    assert_eq!(table.check(1, false), Ok(()));
    // Already open: left as it is.
    assert_eq!(table.open_by_select(1, 6), Some(&mut 5));
}

#[test]
fn a_wrong_length_or_class_is_refused_and_changes_nothing() {
    let mut table = Table::new(7);
    assert_eq!(manage(&mut table, 0x00, 0, 0, None), Err(0x6700));
    assert_eq!(manage(&mut table, 0x00, 0, 0, Some(2)), Err(0x6C01));
    assert_eq!(manage(&mut table, 0x00, 0, 0, Some(256)), Err(0x6C01));
    assert_eq!(manage(&mut table, 0x00, 0, 1, Some(1)), Err(0x6700));
    assert_eq!(manage(&mut table, 0x00, 0x80, 1, Some(1)), Err(0x6700));
    assert_eq!(manage(&mut table, 0x10, 0, 1, None), Err(0x6884));
    assert_eq!(manage(&mut table, 0x80, 0, 1, None), Err(0x6E00));
    let with_data = Command::new(0x00, 0x70, 0, 1).with_data(&[1]);
    assert_eq!(table.manage(&with_data, fork), Err(StatusWord(0x6700)));
    assert_eq!(open(table), [0]);
}

#[test]
fn closing_follows_table_41_and_the_warning_about_the_issuing_channel() {
    let mut table = Table::new(7);
    for n in 1..4 {
        assert_eq!(manage(&mut table, 0x00, 0, n, None), Ok((None, 0x9000)));
    }
    assert_eq!(
        manage(&mut table, 0x00, 0, 1, None),
        Err(0x6A86),
        "open already"
    );
    assert_eq!(
        manage(&mut table, 0x00, 0x80, 0, None),
        Err(0x6A86),
        "the basic channel"
    );
    assert_eq!(
        manage(&mut table, 0x02, 0x80, 1, None),
        Err(0x6985),
        "a third channel"
    );
    assert_eq!(open(table), [0, 1, 2, 3]);
    assert_eq!(manage(&mut table, 0x02, 0x80, 0, None), Ok((None, 0x9000)));
    assert_eq!(manage(&mut table, 0x01, 0x80, 1, None), Ok((None, 0x9000)));
    assert_eq!(manage(&mut table, 0x00, 0x80, 3, None), Ok((None, 0x9000)));
    assert_eq!(open(table), [0]);
    assert_eq!(
        manage(&mut table, 0x00, 0x80, 3, None),
        Ok((None, 0x6200)),
        "not open"
    );
}

#[test]
fn a_card_of_one_channel_has_no_other() {
    let mut table = CardChannels::<u8, 1>::new(0);
    let assign = Command::new(0x00, 0x70, 0, 0).with_le(1);
    assert_eq!(table.manage(&assign, fork), Err(StatusWord(0x6A81)));
    assert_eq!(table.check(1, true), Err(StatusWord(0x6881)));
}

/// Every class byte against the decoder: the channel goes, chaining and secure messaging stay.
#[test]
fn the_class_on_the_basic_channel_keeps_everything_but_the_channel() {
    for cla in 0..=255u8 {
        let basic = on_basic_channel(cla);
        let (before, after) = (Class::decode(cla), Class::decode(basic));
        match before.channel() {
            Some(_) => {
                assert_eq!(after.channel(), Some(0), "{cla:02X}");
                assert_eq!(after.chaining(), before.chaining(), "{cla:02X}");
                let sm = |class| match class {
                    Class::FirstInterindustry {
                        secure_messaging, ..
                    }
                    | Class::FurtherInterindustry {
                        secure_messaging, ..
                    } => Some(secure_messaging),
                    _ => None,
                };
                assert_eq!(sm(after), sm(before), "{cla:02X}");
            }
            None => assert_eq!(basic, cla),
        }
    }
}

#[test]
fn the_capability_bits_read_back_as_the_channels_of_the_card() {
    for (channels, bits, support) in [
        (1, 0x00, ChannelSupport::BasicOnly),
        (2, 0x19, ChannelSupport::FirstInterindustry),
        (4, 0x1B, ChannelSupport::FirstInterindustry),
        (5, 0x1C, ChannelSupport::FurtherInterindustry),
        (7, 0x1E, ChannelSupport::FurtherInterindustry),
        (8, 0x1F, ChannelSupport::FurtherInterindustry),
        (20, 0x1F, ChannelSupport::FurtherInterindustry),
    ] {
        let third_table = channel_capability_bits(channels);
        assert_eq!(third_table, bits, "{channels}");
        let read = CardCapabilities { third_table };
        assert_eq!(read.channel_support(), support, "{channels}");
        if (2..8).contains(&channels) {
            assert_eq!(
                read.max_channels(),
                MaxChannels::UpTo(u8::try_from(channels).unwrap())
            );
        }
    }
}
