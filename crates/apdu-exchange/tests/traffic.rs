//! Exact wire traffic of `exchange`: plain, `61xx`, `6Cxx`, chaining, extended, bounds, errors and
//! the reader-resolves case. Every vector here is `constructed` (the one taken from SP 800-73-5
//! Part 2 is in `sp800_73_vectors.rs`); the mock fails the test if the bytes sent differ.

mod common;

use apdu_core::Command;
use apdu_exchange::{Capabilities, Chaining, Error, GetResponseCla, Policy, WrongLe};
use common::{Mock, MockError, Reply, cat, h, ok, payload, run};

const SHORT: Capabilities = Capabilities::SHORT_APDU;
const D: Policy = Policy::DEFAULT;

/// A GENERAL AUTHENTICATE-shaped command with `data` and Le 256.
fn ga(data: &[u8]) -> Command<'_> {
    Command::new(0x00, 0x87, 0x07, 0x9A)
        .with_data(data)
        .with_le(256)
}

// ---- plain ---------------------------------------------------------------------------------

#[test]
fn plain_9000_is_one_command_and_its_data() {
    // constructed
    let mut m = Mock::new(
        SHORT,
        vec![(h("00 87 07 9A 02 AA BB 00"), ok(h("01 02 90 00")))],
    );
    let out = run(&mut m, &ga(&[0xAA, 0xBB]), &D, 16).unwrap();
    assert_eq!(out, (vec![1, 2], 0x9000));
}

#[test]
fn a_status_other_than_9000_comes_back_as_a_status_not_an_error() {
    // constructed
    let mut m = Mock::new(SHORT, vec![(h("00 87 07 9A 01 AA 00"), ok(h("6A 82")))]);
    let out = run(&mut m, &ga(&[0xAA]), &D, 16).unwrap();
    assert_eq!(out, (vec![], 0x6A82));
}

// ---- 61xx ----------------------------------------------------------------------------------

/// A card holding `object`: answers a `00 CB 3F FF 02 5C 00 00` read with the first 256 bytes,
/// then 256 bytes per GET RESPONSE, `61 00` while at least 256 remain and `61 xx` for the last
/// piece, so the script is the exact traffic of a certificate read.
fn read_script(object: &[u8]) -> Vec<(Vec<u8>, Reply)> {
    let mut steps = Vec::new();
    let mut sent = 0usize;
    let mut command = h("00 CB 3F FF 02 5C 00 00");
    while sent < object.len() {
        let piece = &object[sent..object.len().min(sent + 256)];
        sent += piece.len();
        let left = object.len() - sent;
        let status = match left {
            0 => h("90 00"),
            1..=255 => vec![0x61, u8::try_from(left).unwrap()],
            _ => h("61 00"),
        };
        steps.push((command.clone(), ok(cat(&[piece, &status]))));
        command = h("00 C0 00 00");
        command.push(if left == 0 || left >= 256 {
            0
        } else {
            u8::try_from(left).unwrap()
        });
    }
    steps
}

#[test]
fn a_1856_byte_object_is_reassembled_from_256_byte_pieces() {
    // constructed: a PIV certificate object is up to about 1,856 bytes; 7 pieces of 256 and a
    // last one of 64, so 7 GET RESPONSE commands: `00 C0 00 00 00` x6 then `00 C0 00 00 40`.
    let object = payload(1856);
    let steps = read_script(&object);
    assert_eq!(steps.len(), 8);
    assert_eq!(steps[1].0, h("00 C0 00 00 00"));
    assert_eq!(steps[7].0, h("00 C0 00 00 40"));
    let mut m = Mock::new(SHORT, steps);
    let cmd = Command::new(0x00, 0xCB, 0x3F, 0xFF)
        .with_data(&[0x5C, 0x00])
        .with_le(256);
    // The script's first command is `... 02 5C 00 00`: Lc 02, data 5C 00, Le 00.
    let out = run(&mut m, &cmd, &D, 2000).unwrap();
    assert_eq!(out.1, 0x9000);
    assert_eq!(
        out.0, object,
        "data of every response, concatenated in order"
    );
}

#[test]
fn sw2_zero_in_61_00_asks_for_256_and_61_01_asks_for_one() {
    // constructed; `61 00` followed by `00 C0 00 00 00` is the shape of SP 800-73-5 Part 2
    // Table 25 (see sp800_73_vectors.rs for that one).
    let a = payload(256);
    let mut m = Mock::new(
        SHORT,
        vec![
            (h("00 CA 01 02 00"), ok(h("AA 61 00"))),
            (h("00 C0 00 00 00"), ok(cat(&[&a, &h("61 01")]))),
            (h("00 C0 00 00 01"), ok(h("BB 90 00"))),
        ],
    );
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    let out = run(&mut m, &cmd, &D, 300).unwrap();
    assert_eq!(out.1, 0x9000);
    assert_eq!(out.0, cat(&[&h("AA"), &a, &h("BB")]));
}

#[test]
fn a_status_that_is_not_61xx_ends_the_loop_whatever_data_came_first() {
    // constructed: the second piece ends the loop with an error status; data so far is kept.
    let mut m = Mock::new(
        SHORT,
        vec![
            (h("00 CA 01 02 00"), ok(h("AA 61 05"))),
            (h("00 C0 00 00 05"), ok(h("BB 62 82"))),
        ],
    );
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    assert_eq!(run(&mut m, &cmd, &D, 16).unwrap(), (h("AA BB"), 0x6282));
}

// ---- 6Cxx ----------------------------------------------------------------------------------

#[test]
fn wrong_le_resends_the_same_command_with_the_corrected_le() {
    // constructed
    let mut m = Mock::new(
        SHORT,
        vec![
            (h("00 CA 01 02 10"), ok(h("6C 08"))),
            (h("00 CA 01 02 08"), ok(h("01 02 03 04 05 06 07 08 90 00"))),
        ],
    );
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(0x10);
    assert_eq!(
        run(&mut m, &cmd, &D, 16).unwrap(),
        (h("01 02 03 04 05 06 07 08"), 0x9000)
    );
}

#[test]
fn wrong_le_with_sw2_zero_resends_with_le_256_which_is_wire_00() {
    // constructed
    let mut m = Mock::new(
        SHORT,
        vec![
            (h("00 CA 01 02 10"), ok(h("6C 00"))),
            (h("00 CA 01 02 00"), ok(h("AA 90 00"))),
        ],
    );
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(0x10);
    assert_eq!(run(&mut m, &cmd, &D, 16).unwrap(), (h("AA"), 0x9000));
}

#[test]
fn a_second_wrong_le_is_an_error_and_is_not_retried() {
    // constructed: the script has exactly two commands; a third would panic in the mock.
    let mut m = Mock::new(
        SHORT,
        vec![
            (h("00 CA 01 02 10"), ok(h("6C 08"))),
            (h("00 CA 01 02 08"), ok(h("6C 04"))),
        ],
    );
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(0x10);
    assert_eq!(
        run(&mut m, &cmd, &D, 16),
        Err(Error::RepeatedWrongLe { sw2: 0x04 })
    );
}

#[test]
fn wrong_le_resend_can_be_turned_off_and_then_the_status_is_returned() {
    // constructed: for a command with side effects the caller reports instead of resending.
    let mut m = Mock::new(SHORT, vec![(h("00 CA 01 02 10"), ok(h("6C 08")))]);
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(0x10);
    let policy = D.with_wrong_le(WrongLe::Report);
    assert_eq!(run(&mut m, &cmd, &policy, 16).unwrap(), (vec![], 0x6C08));
}

#[test]
fn wrong_le_on_a_command_without_le_is_returned_not_resent() {
    // constructed: there is no Le to correct, so the 6Cxx is the card misbehaving.
    let mut m = Mock::new(SHORT, vec![(h("00 CA 01 02 01 AA"), ok(h("6C 08")))]);
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_data(&[0xAA]);
    assert_eq!(run(&mut m, &cmd, &D, 16).unwrap(), (vec![], 0x6C08));
}

#[test]
fn wrong_le_then_more_data_follows_get_response() {
    // constructed
    let mut m = Mock::new(
        SHORT,
        vec![
            (h("00 CA 01 02 10"), ok(h("6C 00"))),
            (h("00 CA 01 02 00"), ok(h("AA 61 02"))),
            (h("00 C0 00 00 02"), ok(h("BB CC 90 00"))),
        ],
    );
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(0x10);
    assert_eq!(run(&mut m, &cmd, &D, 16).unwrap(), (h("AA BB CC"), 0x9000));
}

#[test]
fn wrong_le_answering_a_get_response_is_returned_with_the_data_so_far() {
    // constructed: only the original command is corrected after 6Cxx; one answering GET RESPONSE
    // is a status for the caller and is neither resent nor an error.
    let mut m = Mock::new(
        SHORT,
        vec![
            (h("00 CA 01 02 00"), ok(h("AA 61 05"))),
            (h("00 C0 00 00 05"), ok(h("6C 03"))),
        ],
    );
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    assert_eq!(run(&mut m, &cmd, &D, 16).unwrap(), (h("AA"), 0x6C03));
}

// ---- chaining ------------------------------------------------------------------------------

#[test]
fn data_of_0_1_and_255_bytes_is_one_command_never_a_chain() {
    // constructed
    for n in [0usize, 1, 255] {
        let data = payload(n);
        let mut first = h("00 87 07 9A");
        if n > 0 {
            first.push(u8::try_from(n).unwrap());
            first.extend_from_slice(&data);
        }
        first.push(0x00); // Le 256
        let mut m = Mock::new(SHORT, vec![(first, ok(h("AA 90 00")))]);
        assert_eq!(
            run(&mut m, &ga(&data), &D, 16).unwrap(),
            (h("AA"), 0x9000),
            "{n} data bytes"
        );
    }
}

#[test]
fn data_of_256_bytes_is_chained_255_then_1() {
    // constructed: CLA 10 + 255 bytes without Le, then CLA 00 + 1 byte + Le 00.
    let data = payload(256);
    let steps = vec![
        (cat(&[&h("10 87 07 9A FF"), &data[..255]]), ok(h("90 00"))),
        (
            cat(&[&h("00 87 07 9A 01"), &data[255..], &h("00")]),
            ok(h("AA 90 00")),
        ),
    ];
    let mut m = Mock::new(SHORT, steps);
    assert_eq!(run(&mut m, &ga(&data), &D, 16).unwrap(), (h("AA"), 0x9000));
}

#[test]
fn data_of_700_bytes_is_chained_255_255_190_with_le_only_on_the_last() {
    // constructed: 190 is BE.
    let data = payload(700);
    let steps = vec![
        (cat(&[&h("10 87 07 9A FF"), &data[..255]]), ok(h("90 00"))),
        (
            cat(&[&h("10 87 07 9A FF"), &data[255..510]]),
            ok(h("90 00")),
        ),
        (
            cat(&[&h("00 87 07 9A BE"), &data[510..], &h("00")]),
            ok(h("AA 90 00")),
        ),
    ];
    let mut m = Mock::new(SHORT, steps);
    assert_eq!(run(&mut m, &ga(&data), &D, 16).unwrap(), (h("AA"), 0x9000));
}

#[test]
fn a_chain_without_le_has_no_le_on_any_command() {
    // constructed
    let data = payload(300);
    let steps = vec![
        (cat(&[&h("10 87 07 9A FF"), &data[..255]]), ok(h("90 00"))),
        (cat(&[&h("00 87 07 9A 2D"), &data[255..]]), ok(h("90 00"))),
    ];
    let mut m = Mock::new(SHORT, steps);
    let cmd = Command::new(0x00, 0x87, 0x07, 0x9A).with_data(&data);
    assert_eq!(run(&mut m, &cmd, &D, 16).unwrap(), (vec![], 0x9000));
}

#[test]
fn a_failing_intermediate_command_stops_the_chain_and_returns_its_status() {
    // constructed: the script ends after command 2; a third command would panic in the mock.
    let data = payload(700);
    let steps = vec![
        (cat(&[&h("10 87 07 9A FF"), &data[..255]]), ok(h("90 00"))),
        (
            cat(&[&h("10 87 07 9A FF"), &data[255..510]]),
            ok(h("69 82")),
        ),
    ];
    let mut m = Mock::new(SHORT, steps);
    assert_eq!(run(&mut m, &ga(&data), &D, 16).unwrap(), (vec![], 0x6982));
}

#[test]
fn a_failure_of_the_first_command_sends_nothing_more() {
    // constructed
    let data = payload(700);
    let steps = vec![(cat(&[&h("10 87 07 9A FF"), &data[..255]]), ok(h("6A 80")))];
    let mut m = Mock::new(SHORT, steps);
    assert_eq!(run(&mut m, &ga(&data), &D, 16).unwrap(), (vec![], 0x6A80));
}

#[test]
fn an_intermediate_61xx_is_returned_not_followed_with_get_response() {
    // constructed: only 9000 lets a chain go on; 61xx on a non-final command is returned as is.
    let data = payload(300);
    let steps = vec![(cat(&[&h("10 87 07 9A FF"), &data[..255]]), ok(h("61 05")))];
    let mut m = Mock::new(SHORT, steps);
    assert_eq!(run(&mut m, &ga(&data), &D, 16).unwrap(), (vec![], 0x6105));
}

#[test]
fn chaining_never_refuses_data_that_needs_it_and_sends_nothing() {
    // constructed: an empty script, so any command panics.
    let data = payload(256);
    let mut m = Mock::new(SHORT, vec![]);
    let policy = D.with_chaining(Chaining::Never);
    assert_eq!(
        run(&mut m, &ga(&data), &policy, 16),
        Err(Error::ChainingNotAllowed { data_len: 256 })
    );
}

#[test]
fn chaining_never_still_sends_a_command_that_fits() {
    // constructed
    let data = payload(255);
    let mut m = Mock::new(
        SHORT,
        vec![(
            cat(&[&h("00 87 07 9A FF"), &data, &h("00")]),
            ok(h("90 00")),
        )],
    );
    let policy = D.with_chaining(Chaining::Never);
    assert_eq!(
        run(&mut m, &ga(&data), &policy, 16).unwrap(),
        (vec![], 0x9000)
    );
}

#[test]
fn the_last_chained_command_gets_the_wrong_le_resend_and_only_it() {
    // constructed: command 1 is not repeated; command 2 is resent with Le corrected.
    let data = payload(256);
    let steps = vec![
        (cat(&[&h("10 87 07 9A FF"), &data[..255]]), ok(h("90 00"))),
        (
            cat(&[&h("00 87 07 9A 01"), &data[255..], &h("00")]),
            ok(h("6C 02")),
        ),
        (
            cat(&[&h("00 87 07 9A 01"), &data[255..], &h("02")]),
            ok(h("AA BB 90 00")),
        ),
    ];
    let mut m = Mock::new(SHORT, steps);
    assert_eq!(
        run(&mut m, &ga(&data), &D, 16).unwrap(),
        (h("AA BB"), 0x9000)
    );
}

#[test]
fn the_last_chained_command_follows_61xx_with_the_cla_of_a_finished_chain() {
    // constructed: GET RESPONSE after a chain is `00 C0 ...`, not `10 C0 ...`.
    let data = payload(256);
    let steps = vec![
        (cat(&[&h("10 87 07 9A FF"), &data[..255]]), ok(h("90 00"))),
        (
            cat(&[&h("00 87 07 9A 01"), &data[255..], &h("00")]),
            ok(h("AA 61 03")),
        ),
        (h("00 C0 00 00 03"), ok(h("BB CC DD 90 00"))),
    ];
    let mut m = Mock::new(SHORT, steps);
    assert_eq!(
        run(&mut m, &ga(&data), &D, 16).unwrap(),
        (h("AA BB CC DD"), 0x9000)
    );
}

// ---- extended capability -------------------------------------------------------------------

#[test]
fn a_300_byte_command_goes_extended_when_the_transport_takes_extended() {
    // constructed: `00 87 07 9A 00 01 2C <300> 01 00` (extended Lc 012C, extended Le 0100).
    let data = payload(300);
    let steps = vec![(
        cat(&[&h("00 87 07 9A 00 01 2C"), &data, &h("01 00")]),
        ok(h("AA 90 00")),
    )];
    let mut m = Mock::new(Capabilities::EXTENDED_APDU, steps);
    assert_eq!(run(&mut m, &ga(&data), &D, 16).unwrap(), (h("AA"), 0x9000));
}

#[test]
fn the_same_300_byte_command_is_chained_when_the_transport_is_short_only() {
    // constructed: 255 + 45 (2D), the form changed because only the capability changed.
    let data = payload(300);
    let steps = vec![
        (cat(&[&h("10 87 07 9A FF"), &data[..255]]), ok(h("90 00"))),
        (
            cat(&[&h("00 87 07 9A 2D"), &data[255..], &h("00")]),
            ok(h("AA 90 00")),
        ),
    ];
    let mut m = Mock::new(SHORT, steps);
    assert_eq!(run(&mut m, &ga(&data), &D, 16).unwrap(), (h("AA"), 0x9000));
}

#[test]
fn an_extended_transport_with_a_small_command_limit_chains_in_smaller_chunks() {
    // constructed: max_command 100 leaves 94 (5E) data bytes per command with room for Lc and Le.
    let data = payload(300);
    let steps = vec![
        (cat(&[&h("10 87 07 9A 5E"), &data[..94]]), ok(h("90 00"))),
        (cat(&[&h("10 87 07 9A 5E"), &data[94..188]]), ok(h("90 00"))),
        (
            cat(&[&h("10 87 07 9A 5E"), &data[188..282]]),
            ok(h("90 00")),
        ),
        (
            cat(&[&h("00 87 07 9A 12"), &data[282..], &h("00")]),
            ok(h("AA 90 00")),
        ),
    ];
    let caps = Capabilities::EXTENDED_APDU.with_max_command(100);
    let mut m = Mock::new(caps, steps);
    assert_eq!(run(&mut m, &ga(&data), &D, 16).unwrap(), (h("AA"), 0x9000));
}

// A chain on an extended transport: chunk length is the policy's, default 255 (short).

#[test]
fn the_default_policy_chains_in_short_chunks_even_on_an_extended_transport() {
    // constructed: max_command 400 makes 600 bytes a chain; the default keeps 255 short chunks.
    let data = payload(600);
    let steps = vec![
        (cat(&[&h("10 87 07 9A FF"), &data[..255]]), ok(h("90 00"))),
        (
            cat(&[&h("10 87 07 9A FF"), &data[255..510]]),
            ok(h("90 00")),
        ),
        (
            cat(&[&h("00 87 07 9A 5A"), &data[510..], &h("00")]),
            ok(h("AA 90 00")),
        ),
    ];
    let caps = Capabilities::EXTENDED_APDU.with_max_command(400);
    let mut m = Mock::new(caps, steps);
    assert_eq!(run(&mut m, &ga(&data), &D, 16).unwrap(), (h("AA"), 0x9000));
}

#[test]
fn a_large_chunk_limit_chains_in_extended_chunks_on_an_extended_transport() {
    // constructed: chunks of 1000 (03E8) with the extended Lc, no Le on a non-last command; the
    // last holds 500 (01F4) and Le 256 as `01 00`.
    let data = payload(2500);
    let steps = vec![
        (
            cat(&[&h("10 87 07 9A 00 03 E8"), &data[..1000]]),
            ok(h("90 00")),
        ),
        (
            cat(&[&h("10 87 07 9A 00 03 E8"), &data[1000..2000]]),
            ok(h("90 00")),
        ),
        (
            cat(&[&h("00 87 07 9A 00 01 F4"), &data[2000..], &h("01 00")]),
            ok(h("AA 90 00")),
        ),
    ];
    let caps = Capabilities::EXTENDED_APDU.with_max_command(1009);
    let mut m = Mock::new(caps, steps);
    let policy = D.with_chain_chunk_len(1000);
    assert_eq!(
        run(&mut m, &ga(&data), &policy, 16).unwrap(),
        (h("AA"), 0x9000)
    );
}

#[test]
fn the_last_extended_chunk_of_255_or_fewer_bytes_goes_short() {
    // constructed: 1100 bytes in chunks of 1000, so the last holds 100 (64) and is a short command.
    let data = payload(1100);
    let steps = vec![
        (
            cat(&[&h("10 87 07 9A 00 03 E8"), &data[..1000]]),
            ok(h("90 00")),
        ),
        (
            cat(&[&h("00 87 07 9A 64"), &data[1000..], &h("00")]),
            ok(h("AA 90 00")),
        ),
    ];
    let caps = Capabilities::EXTENDED_APDU.with_max_command(1009);
    let mut m = Mock::new(caps, steps);
    let policy = D.with_chain_chunk_len(1000);
    assert_eq!(
        run(&mut m, &ga(&data), &policy, 16).unwrap(),
        (h("AA"), 0x9000)
    );
}

#[test]
fn a_short_only_transport_clamps_a_large_chunk_limit_to_255() {
    // constructed: the limit asks for 1000 and max_command would allow it, but the transport
    // cannot carry extended, so 255 + 45.
    let data = payload(300);
    let steps = vec![
        (cat(&[&h("10 87 07 9A FF"), &data[..255]]), ok(h("90 00"))),
        (
            cat(&[&h("00 87 07 9A 2D"), &data[255..], &h("00")]),
            ok(h("AA 90 00")),
        ),
    ];
    let mut m = Mock::new(SHORT.with_max_command(2000), steps);
    let policy = D.with_chain_chunk_len(1000);
    assert_eq!(
        run(&mut m, &ga(&data), &policy, 16).unwrap(),
        (h("AA"), 0x9000)
    );
}

#[test]
fn the_extended_chunk_is_bounded_by_max_command() {
    // constructed: max_command 700 leaves 700 - 9 = 691 (02B3) data bytes per extended command;
    // 1500 = 691 + 691 + 118 (76, short).
    let data = payload(1500);
    let steps = vec![
        (
            cat(&[&h("10 87 07 9A 00 02 B3"), &data[..691]]),
            ok(h("90 00")),
        ),
        (
            cat(&[&h("10 87 07 9A 00 02 B3"), &data[691..1382]]),
            ok(h("90 00")),
        ),
        (
            cat(&[&h("00 87 07 9A 76"), &data[1382..], &h("00")]),
            ok(h("AA 90 00")),
        ),
    ];
    let caps = Capabilities::EXTENDED_APDU.with_max_command(700);
    let mut m = Mock::new(caps, steps);
    let policy = D.with_chain_chunk_len(5000);
    assert_eq!(
        run(&mut m, &ga(&data), &policy, 16).unwrap(),
        (h("AA"), 0x9000)
    );
}

#[test]
fn the_smallest_extended_chunk_is_256_bytes() {
    // constructed: 256 is the first length that needs the extended Lc (0100); 300 = 256 + 44 (2C).
    let data = payload(300);
    let steps = vec![
        (
            cat(&[&h("10 87 07 9A 00 01 00"), &data[..256]]),
            ok(h("90 00")),
        ),
        (
            cat(&[&h("00 87 07 9A 2C"), &data[256..], &h("00")]),
            ok(h("AA 90 00")),
        ),
    ];
    let caps = Capabilities::EXTENDED_APDU.with_max_command(290);
    let mut m = Mock::new(caps, steps);
    let policy = D.with_chain_chunk_len(256);
    assert_eq!(
        run(&mut m, &ga(&data), &policy, 16).unwrap(),
        (h("AA"), 0x9000)
    );
}

#[test]
fn with_no_room_for_a_256_byte_extended_chunk_the_chunk_falls_back_to_short() {
    // constructed: max_command 200 leaves 191 for an extended chunk, under 256, so the chunk is a
    // short one of 200 - 6 = 194 (C2); 300 = 194 + 106 (6A).
    let data = payload(300);
    let steps = vec![
        (cat(&[&h("10 87 07 9A C2"), &data[..194]]), ok(h("90 00"))),
        (
            cat(&[&h("00 87 07 9A 6A"), &data[194..], &h("00")]),
            ok(h("AA 90 00")),
        ),
    ];
    let caps = Capabilities::EXTENDED_APDU.with_max_command(200);
    let mut m = Mock::new(caps, steps);
    let policy = D.with_chain_chunk_len(1000);
    assert_eq!(
        run(&mut m, &ga(&data), &policy, 16).unwrap(),
        (h("AA"), 0x9000)
    );
}

#[test]
fn an_extended_chunk_never_exceeds_65535_bytes() {
    // constructed: max_command 100000 would allow more, the extended Lc cannot; 70000 =
    // 65535 (FFFF) + 4465 (1171).
    let data = payload(70_000);
    let steps = vec![
        (
            cat(&[&h("10 87 07 9A 00 FF FF"), &data[..65_535]]),
            ok(h("90 00")),
        ),
        (
            cat(&[&h("00 87 07 9A 00 11 71"), &data[65_535..], &h("01 00")]),
            ok(h("AA 90 00")),
        ),
    ];
    let caps = Capabilities::EXTENDED_APDU.with_max_command(100_000);
    let mut m = Mock::new(caps, steps);
    let policy = D.with_chain_chunk_len(usize::MAX);
    assert_eq!(
        run(&mut m, &ga(&data), &policy, 16).unwrap(),
        (h("AA"), 0x9000)
    );
}

#[test]
fn a_chunk_limit_of_zero_is_an_error_and_sends_nothing() {
    // constructed
    let data = payload(300);
    let mut m = Mock::new(SHORT, vec![]);
    let policy = D.with_chain_chunk_len(0);
    assert_eq!(
        run(&mut m, &ga(&data), &policy, 16),
        Err(Error::Apdu(apdu_core::Error::InvalidChunkLen { len: 0 }))
    );
}

#[test]
fn a_chunk_limit_below_255_shortens_the_chunks() {
    // constructed: a limit of 100 (64) on a short transport; 250 = 100 + 100 + 50 (32).
    let data = payload(250);
    let steps = vec![
        (cat(&[&h("10 87 07 9A 64"), &data[..100]]), ok(h("90 00"))),
        (
            cat(&[&h("10 87 07 9A 64"), &data[100..200]]),
            ok(h("90 00")),
        ),
        (
            cat(&[&h("00 87 07 9A 32"), &data[200..], &h("00")]),
            ok(h("AA 90 00")),
        ),
    ];
    let mut m = Mock::new(SHORT.with_max_command(100 + 6 + 100), steps);
    let policy = D.with_chain_chunk_len(100);
    assert_eq!(
        run(&mut m, &ga(&data), &policy, 16).unwrap(),
        (h("AA"), 0x9000)
    );
}

#[test]
fn le_above_256_needs_extended_and_is_an_error_on_a_short_transport() {
    // constructed: Le 1000 is `03 E8` extended, with no data a case 2 extended `00 03 E8`.
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(1000);
    let mut ext = Mock::new(
        Capabilities::EXTENDED_APDU,
        vec![(h("00 CA 01 02 00 03 E8"), ok(h("AA 90 00")))],
    );
    assert_eq!(run(&mut ext, &cmd, &D, 16).unwrap(), (h("AA"), 0x9000));

    let mut short = Mock::new(SHORT, vec![]);
    assert_eq!(
        run(&mut short, &cmd, &D, 16),
        Err(Error::Apdu(apdu_core::Error::LeOutOfRange {
            le: 1000,
            max: 256
        }))
    );
}

#[test]
fn a_command_larger_than_the_transport_limit_with_no_room_for_a_chunk_is_too_large() {
    // constructed: max_command 6 leaves no byte of data per command.
    let data = payload(10);
    let mut m = Mock::new(SHORT.with_max_command(6), vec![]);
    assert!(matches!(
        run(&mut m, &ga(&data), &D, 16),
        Err(Error::CommandTooLarge { max: 6, .. })
    ));
}

// ---- bounds and errors ---------------------------------------------------------------------

#[test]
fn an_output_buffer_one_byte_too_small_is_output_full_and_one_exact_byte_is_enough() {
    // constructed: 4 data bytes.
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    let steps = || vec![(h("00 CA 01 02 00"), ok(h("01 02 03 04 90 00")))];
    let mut m = Mock::new(SHORT, steps());
    assert_eq!(
        run(&mut m, &cmd, &D, 3),
        Err(Error::OutputFull { capacity: 3 })
    );
    let mut m = Mock::new(SHORT, steps());
    assert_eq!(
        run(&mut m, &cmd, &D, 4).unwrap(),
        (h("01 02 03 04"), 0x9000)
    );
}

#[test]
fn output_full_is_also_reported_when_a_later_get_response_overflows() {
    // constructed: 2 bytes fit, the 2 of the second piece do not.
    let mut m = Mock::new(
        SHORT,
        vec![
            (h("00 CA 01 02 00"), ok(h("01 02 61 02"))),
            (h("00 C0 00 00 02"), ok(h("03 04 90 00"))),
        ],
    );
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    assert_eq!(
        run(&mut m, &cmd, &D, 3),
        Err(Error::OutputFull { capacity: 3 })
    );
}

#[test]
fn the_get_response_bound_is_reached_after_exactly_that_many_commands() {
    // constructed: limit 3; the card answers 61 00 forever; the script is the command and 3 GET
    // RESPONSE, and the 4th 61 00 is the error.
    let steps = vec![
        (h("00 CA 01 02 00"), ok(h("61 00"))),
        (h("00 C0 00 00 00"), ok(h("61 00"))),
        (h("00 C0 00 00 00"), ok(h("61 00"))),
        (h("00 C0 00 00 00"), ok(h("61 00"))),
    ];
    let mut m = Mock::new(SHORT, steps);
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    let policy = D.with_max_get_response(3);
    assert_eq!(
        run(&mut m, &cmd, &policy, 16),
        Err(Error::GetResponseLimit { limit: 3 })
    );
}

#[test]
fn a_card_that_finishes_on_the_last_allowed_get_response_is_not_an_error() {
    // constructed: limit 3 and exactly 3 GET RESPONSE.
    let steps = vec![
        (h("00 CA 01 02 00"), ok(h("01 61 00"))),
        (h("00 C0 00 00 00"), ok(h("02 61 00"))),
        (h("00 C0 00 00 00"), ok(h("03 61 01"))),
        (h("00 C0 00 00 01"), ok(h("04 90 00"))),
    ];
    let mut m = Mock::new(SHORT, steps);
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    let policy = D.with_max_get_response(3);
    assert_eq!(
        run(&mut m, &cmd, &policy, 16).unwrap(),
        (h("01 02 03 04"), 0x9000)
    );
}

#[test]
fn the_default_bound_suffices_for_a_64_kib_object() {
    // constructed: 65536 bytes in 256 pieces: the command and 255 GET RESPONSE.
    let object = payload(65_536);
    let mut steps = Vec::new();
    for (i, piece) in object.chunks(256).enumerate() {
        let left = object.len() - (i + 1) * 256;
        let status = if left == 0 { h("90 00") } else { h("61 00") };
        let command = if i == 0 {
            h("00 CA 01 02 00")
        } else {
            h("00 C0 00 00 00")
        };
        steps.push((command, ok(cat(&[piece, &status]))));
    }
    let mut m = Mock::new(SHORT, steps);
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    let out = run(&mut m, &cmd, &D, 70_000).unwrap();
    assert_eq!(out.1, 0x9000);
    assert_eq!(out.0, object);
}

#[test]
fn a_transport_error_on_the_second_get_response_is_carried_through_unchanged() {
    // constructed
    let steps = vec![
        (h("00 CA 01 02 00"), ok(h("01 61 00"))),
        (h("00 C0 00 00 00"), ok(h("02 61 00"))),
        (h("00 C0 00 00 00"), Reply::Fail(MockError(7))),
    ];
    let mut m = Mock::new(SHORT, steps);
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    assert_eq!(
        run(&mut m, &cmd, &D, 16),
        Err(Error::Transport(MockError(7)))
    );
}

#[test]
fn a_transport_error_on_the_first_command_and_on_a_chain_member_are_carried_through() {
    // constructed
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    let mut m = Mock::new(
        SHORT,
        vec![(h("00 CA 01 02 00"), Reply::Fail(MockError(1)))],
    );
    assert_eq!(
        run(&mut m, &cmd, &D, 16),
        Err(Error::Transport(MockError(1)))
    );

    let data = payload(256);
    let steps = vec![
        (cat(&[&h("10 87 07 9A FF"), &data[..255]]), ok(h("90 00"))),
        (
            cat(&[&h("00 87 07 9A 01"), &data[255..], &h("00")]),
            Reply::Fail(MockError(2)),
        ),
    ];
    let mut m = Mock::new(SHORT, steps);
    assert_eq!(
        run(&mut m, &ga(&data), &D, 16),
        Err(Error::Transport(MockError(2)))
    );
}

#[test]
fn a_response_of_one_byte_is_a_parse_error_and_an_overlong_claim_is_a_length_error() {
    // constructed
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    let mut m = Mock::new(SHORT, vec![(h("00 CA 01 02 00"), ok(h("90")))]);
    assert_eq!(
        run(&mut m, &cmd, &D, 16),
        Err(Error::Apdu(apdu_core::Error::ResponseTooShort))
    );
    let mut m = Mock::new(SHORT, vec![(h("00 CA 01 02 00"), Reply::Claim(259))]);
    assert_eq!(
        run(&mut m, &cmd, &D, 16),
        Err(Error::TransportLength {
            reported: 259,
            capacity: 258
        })
    );
}

// ---- GET RESPONSE class --------------------------------------------------------------------

#[test]
fn get_response_carries_the_same_cla_as_the_command() {
    // constructed. ISO/IEC 7816-4:2005 §5.1.3 (61XX): GET RESPONSE is issued with the same CLA
    // as the command; ISO/IEC 7816-3:2006 §12.2.1 keeps the chaining CLA on every TPDU of a
    // non-last pair. Bit 5 is a chaining flag only in 000x xxxx and 01xx xxxx (7816-4:2005 §5.1.1),
    // so in the proprietary class 80..FE it must not be cleared (90 stays 90).
    for cla in [0x0Cu8, 0x80, 0x90, 0xB0, 0x10, 0x50] {
        let mut sent = vec![cla];
        sent.extend(h("CA 01 02 00"));
        let get = format!("{cla:02X} C0 00 00 05");
        let steps = vec![(sent, ok(h("AA 61 05"))), (h(&get), ok(h("BB 90 00")))];
        let mut m = Mock::new(SHORT, steps);
        let cmd = Command::new(cla, 0xCA, 0x01, 0x02).with_le(256);
        assert_eq!(
            run(&mut m, &cmd, &D, 16).unwrap(),
            (h("AA BB"), 0x9000),
            "CLA {cla:02X}"
        );
    }
}

#[test]
fn a_fixed_get_response_cla_overrides_the_command_cla() {
    // constructed: SP 800-73-5 Part 2 shows `00 C0` after a 0C command.
    let steps = vec![
        (h("0C CA 01 02 00"), ok(h("AA 61 05"))),
        (h("00 C0 00 00 05"), ok(h("BB 90 00"))),
    ];
    let mut m = Mock::new(SHORT, steps);
    let cmd = Command::new(0x0C, 0xCA, 0x01, 0x02).with_le(256);
    let policy = D.with_get_response_cla(GetResponseCla::Fixed(0x00));
    assert_eq!(
        run(&mut m, &cmd, &policy, 16).unwrap(),
        (h("AA BB"), 0x9000)
    );
}

// ---- reader resolves (CCID APDU level) -----------------------------------------------------

#[test]
fn when_the_reader_resolves_a_61xx_that_reaches_the_host_is_not_followed() {
    // constructed: CCID 1.1 §7.3, T=0 case 4 at the APDU level: the reader sends GET RESPONSE and
    // the host sees data and 9000. If a 61xx still arrives the host must not send a second GET
    // RESPONSE; the script has one command, a second would panic in the mock.
    let mut m = Mock::new(
        SHORT.with_reader_resolves(true),
        vec![(h("00 CA 01 02 00"), ok(h("AA 61 05")))],
    );
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    assert_eq!(run(&mut m, &cmd, &D, 16).unwrap(), (h("AA"), 0x6105));
}

#[test]
fn when_the_reader_resolves_a_6cxx_is_not_resent_either() {
    // constructed
    let mut m = Mock::new(
        SHORT.with_reader_resolves(true),
        vec![(h("00 CA 01 02 10"), ok(h("6C 08")))],
    );
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(0x10);
    assert_eq!(run(&mut m, &cmd, &D, 16).unwrap(), (vec![], 0x6C08));
}

#[test]
fn when_the_reader_resolves_the_full_reply_arrives_with_9000_and_one_command_is_sent() {
    // constructed: what CCID 1.1 §7.3 shows at the APDU level (Data(Licc), 90h, 00h).
    let a = payload(256);
    let mut m = Mock::new(
        SHORT.with_reader_resolves(true),
        vec![(h("00 CA 01 02 00"), ok(cat(&[&a, &h("90 00")])))],
    );
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    assert_eq!(run(&mut m, &cmd, &D, 300).unwrap(), (a, 0x9000));
}

#[test]
fn when_the_reader_resolves_a_chain_is_still_the_hosts_job() {
    // constructed: command chaining is a CLA property, not a transport-level resolution.
    let data = payload(256);
    let steps = vec![
        (cat(&[&h("10 87 07 9A FF"), &data[..255]]), ok(h("90 00"))),
        (
            cat(&[&h("00 87 07 9A 01"), &data[255..], &h("00")]),
            ok(h("AA 90 00")),
        ),
    ];
    let mut m = Mock::new(SHORT.with_reader_resolves(true), steps);
    assert_eq!(run(&mut m, &ga(&data), &D, 16).unwrap(), (h("AA"), 0x9000));
}

#[test]
fn a_host_resolving_transport_that_already_got_9000_sends_no_get_response() {
    // constructed: the PC/SC case: the level is unknown, reader_resolves is false, the reader
    // already did the GET RESPONSE; the status is 9000 so the loop is a no-op (idempotence).
    let a = payload(256);
    let mut m = Mock::new(
        SHORT,
        vec![(h("00 CA 01 02 00"), ok(cat(&[&a, &h("90 00")])))],
    );
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    assert_eq!(run(&mut m, &cmd, &D, 300).unwrap(), (a, 0x9000));
}

#[test]
fn the_default_capabilities_leave_resolution_to_the_host() {
    assert!(!Capabilities::default().reader_resolves);
    assert!(!Capabilities::default().extended);
    assert_eq!(Capabilities::default().max_command, 261);
    assert_eq!(Capabilities::default().max_response, 258);
    assert_eq!(Policy::default(), Policy::DEFAULT);
    assert_eq!(Policy::DEFAULT.max_get_response, 256);
}
