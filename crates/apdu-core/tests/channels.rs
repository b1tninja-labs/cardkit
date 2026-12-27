//! MANAGE CHANNEL, ISO/IEC 7816-4:2005 §7.1.2 (Table 41). Every byte string here is `constructed`
//! from the table's field values; the standard gives no worked example.

use apdu_core::{
    ChannelError, Command, Form, ManageChannel, Response, StatusWord, assigned_channel,
    is_completed,
};

fn bytes(command: Command<'_>) -> Vec<u8> {
    let mut out = [0u8; 16];
    let n = command.encode_into(Form::Short, &mut out).unwrap();
    out[..n].to_vec()
}

#[test]
fn the_five_forms_of_table_41() {
    // constructed
    let cases: [(ManageChannel, u8, &[u8]); 8] = [
        (
            ManageChannel::OpenAssigned,
            0x00,
            &[0x00, 0x70, 0x00, 0x00, 0x01],
        ),
        (ManageChannel::Open(1), 0x00, &[0x00, 0x70, 0x00, 0x01]),
        (ManageChannel::Open(19), 0x00, &[0x00, 0x70, 0x00, 0x13]),
        (
            ManageChannel::CloseClaChannel,
            0x02,
            &[0x02, 0x70, 0x80, 0x00],
        ),
        // Channel 5 in a further interindustry class byte.
        (
            ManageChannel::CloseClaChannel,
            0x41,
            &[0x41, 0x70, 0x80, 0x00],
        ),
        (ManageChannel::Close(1), 0x00, &[0x00, 0x70, 0x80, 0x01]),
        (ManageChannel::Close(19), 0x00, &[0x00, 0x70, 0x80, 0x13]),
        // §7.1.2 warns that the card may abort this one; it is built all the same.
        (ManageChannel::Close(2), 0x01, &[0x01, 0x70, 0x80, 0x02]),
    ];
    for (form, cla, expected) in cases {
        assert_eq!(bytes(form.command(cla).unwrap()), expected, "{form:?}");
    }
}

#[test]
fn channel_numbers_outside_1_to_19_are_refused() {
    for n in [0, 20, 255] {
        for form in [ManageChannel::Open(n), ManageChannel::Close(n)] {
            assert_eq!(form.command(0x00), Err(ChannelError::Number(n)), "{form:?}");
        }
    }
}

#[test]
fn closing_the_channel_of_cla_needs_a_non_basic_one() {
    for cla in [0x00, 0x0C, 0x10] {
        assert_eq!(
            ManageChannel::CloseClaChannel.command(cla),
            Err(ChannelError::BasicChannelInClass { cla })
        );
    }
}

#[test]
fn only_interindustry_classes_have_channels() {
    for cla in [0x20, 0x3F, 0x80, 0xFE, 0xFF] {
        for form in [ManageChannel::OpenAssigned, ManageChannel::Close(1)] {
            assert_eq!(form.command(cla), Err(ChannelError::Class { cla }));
        }
    }
}

#[test]
fn every_p1_p2_is_one_form_or_reserved_and_the_builder_round_trips() {
    let mut defined = 0;
    for p1 in 0..=255u8 {
        for p2 in 0..=255u8 {
            let expected = matches!(p1, 0x00 | 0x80) && p2 <= 0x13;
            let form = ManageChannel::from_p1_p2(p1, p2);
            assert_eq!(form.is_some(), expected, "{p1:02X} {p2:02X}");
            if let Some(form) = form {
                defined += 1;
                let command = form.command(0x01).unwrap();
                assert_eq!((command.p1, command.p2), (p1, p2));
            }
        }
    }
    assert_eq!(defined, 40);
}

#[test]
fn the_assigned_channel_is_one_byte_from_01_to_13() {
    // constructed
    let read = |wire: &[u8]| assigned_channel(&Response::parse(wire).unwrap());
    assert_eq!(read(&[0x01, 0x90, 0x00]), Ok(1));
    assert_eq!(read(&[0x13, 0x90, 0x00]), Ok(19));
    // A warning status says the process was completed (§5.1.3, Figure 1).
    assert_eq!(read(&[0x02, 0x62, 0x00]), Ok(2));
    assert_eq!(read(&[0x00, 0x90, 0x00]), Err(ChannelError::Number(0)));
    assert_eq!(read(&[0x14, 0x90, 0x00]), Err(ChannelError::Number(20)));
    assert_eq!(read(&[0x90, 0x00]), Err(ChannelError::Length(0)));
    assert_eq!(
        read(&[0x01, 0x02, 0x90, 0x00]),
        Err(ChannelError::Length(2))
    );
    assert_eq!(
        read(&[0x01, 0x6A, 0x81]),
        Err(ChannelError::NotCompleted(StatusWord(0x6A81)))
    );
}

#[test]
fn completed_is_normal_or_warning_processing() {
    for sw in [0x9000, 0x6100, 0x6200, 0x6283, 0x6300, 0x63C2] {
        assert!(is_completed(StatusWord(sw)), "{sw:04X}");
    }
    for sw in [
        0x6400, 0x6581, 0x6881, 0x6982, 0x6A81, 0x6C01, 0x9001, 0x6000,
    ] {
        assert!(!is_completed(StatusWord(sw)), "{sw:04X}");
    }
}
