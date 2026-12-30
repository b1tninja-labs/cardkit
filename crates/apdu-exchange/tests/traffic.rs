//! Exact wire traffic of `exchange`: plain, `61xx`, `6Cxx`, chaining, extended, bounds, errors and
//! the reader-resolves case. Every vector here is `constructed` (the one taken from SP 800-73-5
//! Part 2 is in `sp800_73_vectors.rs`); the mock fails the test if the bytes sent differ.

mod common;

use apdu_core::{Command, Form};
use apdu_exchange::{Capabilities, Chaining, Error, GetResponseCla, Oversize, Policy, WrongLe};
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

#[test]
fn a_6cxx_behind_a_readers_get_response_resends_the_command() {
    // constructed: a T=0 APDU level reader got `61 xx`, sent GET RESPONSE itself and was answered `6C 10`,
    // which it maps onto the response unchanged (ISO/IEC 7816-3:2006 §12.2.5 case 4S.3). The host sees only
    // `6C 10` and sends the executed command again. This pins an [open] row of the ROADMAP, not a wish.
    let script = || {
        vec![
            (h("00 87 07 9A 01 AA 00"), ok(h("6C 10"))),
            (h("00 87 07 9A 01 AA 10"), ok(h("BB 90 00"))),
        ]
    };
    let mut m = Mock::new(SHORT, script());
    let out = run(&mut m, &ga(&[0xAA]), &D, 16).unwrap();
    assert_eq!(out, (h("BB"), 0x9000));
    // the caller's opt-out
    let mut m = Mock::new(SHORT, script().into_iter().take(1).collect());
    let report = D.with_wrong_le(WrongLe::Report);
    let out = run(&mut m, &ga(&[0xAA]), &report, 16).unwrap();
    assert_eq!(out, (vec![], 0x6C10));
}

#[test]
fn get_response_asks_for_no_more_than_one_response_can_hold() {
    // constructed
    let a = payload(98);
    let mut m = Mock::new(
        SHORT.with_max_response(100),
        vec![
            (h("00 CA 01 02 00"), ok(h("61 00"))),
            (h("00 C0 00 00 62"), ok(cat(&[&a, &h("61 05")]))),
            (h("00 C0 00 00 05"), ok(h("01 02 03 04 05 90 00"))),
        ],
    );
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    let out = run(&mut m, &cmd, &D, 300).unwrap();
    assert_eq!(out, (cat(&[&a, &h("01 02 03 04 05")]), 0x9000));

    let mut m = Mock::new(
        SHORT.with_max_response(3),
        vec![
            (h("00 CA 01 02 00"), ok(h("61 02"))),
            (h("00 C0 00 00 01"), ok(h("AA 61 01"))),
            (h("00 C0 00 00 01"), ok(h("BB 90 00"))),
        ],
    );
    assert_eq!(run(&mut m, &cmd, &D, 16).unwrap(), (h("AA BB"), 0x9000));
}

#[test]
fn get_response_is_not_sent_when_a_response_holds_no_data_byte() {
    // constructed
    let mut m = Mock::new(
        SHORT.with_max_response(2),
        vec![(h("00 CA 01 02 00"), ok(h("61 05")))],
    );
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    assert_eq!(run(&mut m, &cmd, &D, 16).unwrap(), (vec![], 0x6105));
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
fn an_le_the_last_chain_command_cannot_carry_is_refused_before_the_first_command_is_sent() {
    // constructed: 300 data bytes need a chain on a short transport, and Le 1000 cannot be encoded short. The
    // refusal used to come from the last command, after 255 bytes had already gone to the card. The empty
    // script fails the test if anything is sent.
    let data = payload(300);
    let cmd = Command::new(0x00, 0xCB, 0x3F, 0xFF)
        .with_data(&data)
        .with_le(1000);
    let mut short = Mock::new(SHORT, vec![]);
    assert_eq!(
        run(&mut short, &cmd, &D, 16),
        Err(Error::Apdu(apdu_core::Error::LeOutOfRange {
            le: 1000,
            max: 256
        }))
    );
    // the same where the limit is what refuses: under max_command 9 not even one data byte fits beside an
    // extended Le (4 + 3 + 1 + 2 = 10).
    let data = payload(280);
    let cmd = Command::new(0x00, 0xCB, 0x3F, 0xFF)
        .with_data(&data)
        .with_le(1000);
    let mut small = Mock::new(Capabilities::EXTENDED_APDU.with_max_command(9), vec![]);
    assert!(matches!(
        run(&mut small, &cmd, &D, 16),
        Err(Error::CommandTooLarge { max: 9, .. })
    ));
}

#[test]
fn the_last_chain_command_is_cut_short_enough_to_carry_the_le() {
    // constructed: max_command 100 gives pieces of 94; 280 data bytes leave 92, and with Le 1000 the extended
    // last command would be 101 bytes. One byte moves to the piece before: 94, 94, 1, 91.
    let data = payload(280);
    let cmd = Command::new(0x00, 0xCB, 0x3F, 0xFF)
        .with_data(&data)
        .with_le(1000);
    let steps = vec![
        (cat(&[&h("10 CB 3F FF 5E"), &data[..94]]), ok(h("90 00"))),
        (cat(&[&h("10 CB 3F FF 5E"), &data[94..188]]), ok(h("90 00"))),
        (
            cat(&[&h("10 CB 3F FF 01"), &data[188..189]]),
            ok(h("90 00")),
        ),
        (
            cat(&[&h("00 CB 3F FF 00 00 5B"), &data[189..], &h("03 E8")]),
            ok(h("90 00")),
        ),
    ];
    let mut m = Mock::new(Capabilities::EXTENDED_APDU.with_max_command(100), steps);
    assert_eq!(run(&mut m, &cmd, &D, 16).unwrap(), (vec![], 0x9000));
}

#[test]
fn data_that_fits_one_apdu_only_without_its_le_is_chained() {
    // constructed: 261 bytes, extended taken, 253 data bytes and Le 512. Without the Le the command is a
    // 258-byte short APDU; with it, the extended form needs 262. A last command of 252 bytes is 261.
    let data = payload(253);
    let cmd = put(&data).with_le(512);
    let steps = vec![
        (cat(&[&h("10 DB 3F FF 01"), &data[..1]]), ok(h("90 00"))),
        (
            cat(&[&h("00 DB 3F FF 00 00 FC"), &data[1..], &h("02 00")]),
            ok(h("90 00")),
        ),
    ];
    let mut m = Mock::new(SHORT.with_extended(true), steps);
    assert_eq!(run(&mut m, &cmd, &D, 16).unwrap(), (vec![], 0x9000));
    let mut m = Mock::new(SHORT.with_extended(true), vec![]);
    assert_eq!(
        run(&mut m, &cmd, &D.with_chaining(Chaining::Never), 16),
        Err(Error::ChainingNotAllowed { data_len: 253 })
    );
}

#[test]
fn a_command_larger_than_the_transport_limit_with_no_room_for_a_chunk_is_too_large() {
    // constructed: max_command 5 leaves no byte of data per command (header and Lc take 5).
    let data = payload(10);
    let mut m = Mock::new(SHORT.with_max_command(5), vec![]);
    assert!(matches!(
        run(&mut m, &ga(&data), &D, 16),
        Err(Error::CommandTooLarge { max: 5, .. })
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

#[cfg(feature = "pcsc")]
#[test]
fn a_pcsc_connection_leaves_61xx_and_6cxx_to_the_host() {
    // constructed. PC/SC Part 3 §3.1.2.1.2: a reader subsystem need only process the ACK procedure byte and
    // returns the card's other response bytes to the application. §4.3.2.1: T=0 takes short Lc and Le only.
    use apdu_exchange::pcsc::CAPABILITIES;
    const { assert!(!CAPABILITIES.extended) };
    let mut m = Mock::new(
        CAPABILITIES,
        vec![
            (h("00 CA 01 02 00"), ok(h("6C 02"))),
            (h("00 CA 01 02 02"), ok(h("AA 61 01"))),
            (h("00 C0 00 00 01"), ok(h("BB 90 00"))),
        ],
    );
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02).with_le(256);
    assert_eq!(run(&mut m, &cmd, &D, 16).unwrap(), (h("AA BB"), 0x9000));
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

// ---- ENVELOPE (ISO/IEC 7816-4:2005 §7.6.2, ISO/IEC 7816-3:2006 §12.2.7 and §12.2.8) --------

const ENVELOPE: Policy = Policy::DEFAULT.with_oversize(Oversize::Envelope);

/// `command` in the extended form, as `apdu-core` encodes it.
fn extended_bytes(command: &Command<'_>) -> Vec<u8> {
    let mut buf = vec![0u8; 70_000];
    let n = command.encode_into(Form::Extended, &mut buf).unwrap();
    buf.truncate(n);
    buf
}

/// The script of an ENVELOPE exchange: `apdu` cut in 255-byte segments, `00 C2 00 00 Lc segment`,
/// each answered `9000` but the last, which gets `last_le` appended and `last_reply`.
fn envelope_steps(apdu: &[u8], last_le: Option<u8>, last_reply: &str) -> Vec<(Vec<u8>, Reply)> {
    let count = apdu.chunks(255).count();
    apdu.chunks(255)
        .enumerate()
        .map(|(i, seg)| {
            let last = i + 1 == count;
            let mut bytes = cat(&[&h("00 C2 00 00"), &[u8::try_from(seg.len()).unwrap()], seg]);
            if let (true, Some(le)) = (last, last_le) {
                bytes.push(le);
            }
            (bytes, ok(h(if last { last_reply } else { "90 00" })))
        })
        .collect()
}

fn put(data: &[u8]) -> Command<'_> {
    Command::new(0x00, 0xDB, 0x3F, 0xFF).with_data(data)
}

#[test]
fn a_300_byte_command_goes_in_two_envelopes_of_255_and_52_bytes() {
    // constructed: the extended APDU is `00 DB 3F FF 00 01 2C <300 bytes>` (307 bytes), cut at 255.
    let data = payload(300);
    let apdu = cat(&[&h("00 DB 3F FF 00 01 2C"), &data]);
    let steps = vec![
        (cat(&[&h("00 C2 00 00 FF"), &apdu[..255]]), ok(h("90 00"))),
        (cat(&[&h("00 C2 00 00 34"), &apdu[255..]]), ok(h("90 00"))),
    ];
    let mut m = Mock::new(SHORT, steps);
    assert_eq!(
        run(&mut m, &put(&data), &ENVELOPE, 16).unwrap(),
        (vec![], 0x9000)
    );
}

#[test]
fn the_envelope_segments_are_the_extended_encoding_of_the_command() {
    // constructed: for several sizes, with and without Le, the segments sent are exactly the
    // bytes `apdu-core` encodes in the extended form, cut at 255.
    for (len, le) in [
        (256, None),
        (300, Some(10u32)),
        (508, None),
        (509, Some(256)),
        (765, Some(1)),
        (1000, None),
        (65_535, Some(256)),
    ] {
        let data = payload(len);
        let mut cmd = put(&data);
        cmd.le = le;
        // The ENVELOPE's own Le is short; the encapsulated Le is the extended one.
        let wire_le = le.map(|v| u8::try_from(v & 0xFF).unwrap());
        let steps = envelope_steps(&extended_bytes(&cmd), wire_le, "90 00");
        let mut m = Mock::new(SHORT, steps);
        assert_eq!(
            run(&mut m, &cmd, &ENVELOPE, 16).unwrap(),
            (vec![], 0x9000),
            "data {len}, le {le:?}"
        );
    }
}

/// A segment ending at `7 + Nc` would read as a string sent without its Le, so none does when there is one.
#[test]
fn no_envelope_segment_ends_exactly_before_the_le() {
    // constructed: around Nc = 255k - 7, where `7 + Nc` is a multiple of 255.
    for (nc, le, lengths) in [
        (502, Some(256u32), &[255, 255, 1][..]),
        (503, Some(256), &[255, 254, 3]),
        (504, Some(256), &[255, 255, 3]),
        (758, Some(256), &[255, 255, 254, 3]),
        // Without an Le there is nothing to keep together.
        (503, None, &[255, 255]),
        (505, None, &[255, 255, 2]),
    ] {
        let data = payload(nc);
        let mut cmd = put(&data);
        cmd.le = le;
        let apdu = extended_bytes(&cmd);
        assert_eq!(apdu.len(), lengths.iter().sum::<usize>(), "{nc}");
        let mut rest = &apdu[..];
        let steps = lengths
            .iter()
            .enumerate()
            .map(|(i, &len)| {
                let (segment, after) = rest.split_at(len);
                rest = after;
                let p3 = [u8::try_from(len).unwrap()];
                let mut bytes = cat(&[&h("00 C2 00 00"), &p3, segment]);
                if i + 1 == lengths.len() && le.is_some() {
                    bytes.push(0x00);
                }
                (bytes, ok(h("90 00")))
            })
            .collect();
        let mut m = Mock::new(SHORT, steps);
        assert_eq!(
            run(&mut m, &cmd, &ENVELOPE, 16).unwrap(),
            (vec![], 0x9000),
            "{nc} {le:?}"
        );
    }
}

#[test]
fn a_last_envelope_that_needs_the_extended_form_is_cut_short_enough_to_fit() {
    // constructed: a transport of 261 bytes that takes extended APDUs, 500 data bytes and Le 300. The
    // encapsulated APDU is 7 + 500 + 2 = 509 bytes. Le 300 does not fit a short ENVELOPE, so the last ENVELOPE
    // is `00 C2 00 00 00 00 Lc <segment> 01 2C`, 9 bytes more than its segment: at most 252 segment bytes in 261.
    // Cutting at 255 leaves a last segment of 254, which would be refused as too large although 255 + 2 + 252
    // sends the same bytes.
    let data = payload(500);
    let cmd = put(&data).with_le(300);
    let apdu = cat(&[&h("00 DB 3F FF 00 01 F4"), &data, &h("01 2C")]);
    assert_eq!(apdu.len(), 509);
    let steps = vec![
        (cat(&[&h("00 C2 00 00 FF"), &apdu[..255]]), ok(h("90 00"))),
        (
            cat(&[&h("00 C2 00 00 02"), &apdu[255..257]]),
            ok(h("90 00")),
        ),
        (
            cat(&[&h("00 C2 00 00 00 00 FC"), &apdu[257..], &h("01 2C")]),
            ok(h("90 00")),
        ),
    ];
    let mut m = Mock::new(SHORT.with_extended(true), steps);
    assert_eq!(run(&mut m, &cmd, &ENVELOPE, 16).unwrap(), (vec![], 0x9000));
}

#[test]
fn data_that_fits_one_apdu_only_without_its_le_still_goes_by_envelope() {
    // constructed: 261 bytes, extended taken, 253 data bytes and Le 512. Without the Le the command is a
    // 258-byte short APDU; with it, the extended form needs 262. The command does not fit one APDU, so it is
    // split: the encapsulated APDU is 7 + 253 + 2 = 262 bytes, 255 in the first ENVELOPE and 7 in the last.
    let data = payload(253);
    let cmd = put(&data).with_le(512);
    let apdu = cat(&[&h("00 DB 3F FF 00 00 FD"), &data, &h("02 00")]);
    let steps = vec![
        (cat(&[&h("00 C2 00 00 FF"), &apdu[..255]]), ok(h("90 00"))),
        (
            cat(&[&h("00 C2 00 00 00 00 07"), &apdu[255..], &h("02 00")]),
            ok(h("90 00")),
        ),
    ];
    let mut m = Mock::new(SHORT.with_extended(true), steps);
    assert_eq!(run(&mut m, &cmd, &ENVELOPE, 16).unwrap(), (vec![], 0x9000));

    // constructed: the same in the short form on a 100-byte transport: 95 data bytes and Le 1 make 101
    // bytes, so segments of 94 and 10 (7 + 95 + 2 = 104).
    let data = payload(95);
    let cmd = put(&data).with_le(1);
    let apdu = cat(&[&h("00 DB 3F FF 00 00 5F"), &data, &h("00 01")]);
    let steps = vec![
        (cat(&[&h("00 C2 00 00 5E"), &apdu[..94]]), ok(h("90 00"))),
        (
            cat(&[&h("00 C2 00 00 0A"), &apdu[94..], &h("01")]),
            ok(h("90 00")),
        ),
    ];
    let mut m = Mock::new(SHORT.with_max_command(100), steps);
    assert_eq!(run(&mut m, &cmd, &ENVELOPE, 16).unwrap(), (vec![], 0x9000));
}

#[test]
fn the_last_envelope_carries_the_le_and_its_response_is_the_response() {
    // constructed: Le 10 (`00 0A` in the encapsulated APDU, `0A` on the last ENVELOPE only).
    let data = payload(300);
    let cmd = put(&data).with_le(10);
    let apdu = cat(&[&h("00 DB 3F FF 00 01 2C"), &data, &h("00 0A")]);
    assert_eq!(apdu.len(), 309);
    let steps = vec![
        (cat(&[&h("00 C2 00 00 FF"), &apdu[..255]]), ok(h("90 00"))),
        (
            cat(&[&h("00 C2 00 00 36"), &apdu[255..], &h("0A")]),
            ok(h("01 02 03 04 05 06 07 08 09 0A 90 00")),
        ),
    ];
    let mut m = Mock::new(SHORT, steps);
    assert_eq!(
        run(&mut m, &cmd, &ENVELOPE, 16).unwrap(),
        (h("01 02 03 04 05 06 07 08 09 0A"), 0x9000)
    );
}

#[test]
fn a_first_6d00_means_no_envelope_support_and_is_returned_unchanged() {
    // constructed: the script has one command; a second would panic in the mock.
    let data = payload(300);
    let apdu = extended_bytes(&put(&data));
    let steps = vec![(cat(&[&h("00 C2 00 00 FF"), &apdu[..255]]), ok(h("6D 00")))];
    let mut m = Mock::new(SHORT, steps);
    assert_eq!(
        run(&mut m, &put(&data), &ENVELOPE, 16).unwrap(),
        (vec![], 0x6D00)
    );
}

#[test]
fn an_envelope_that_does_not_answer_9000_ends_the_exchange() {
    // constructed: 765 data bytes make four segments; the second fails, so two are sent.
    let data = payload(765);
    let apdu = extended_bytes(&put(&data));
    let steps = vec![
        (cat(&[&h("00 C2 00 00 FF"), &apdu[..255]]), ok(h("90 00"))),
        (
            cat(&[&h("00 C2 00 00 FF"), &apdu[255..510]]),
            ok(h("69 85")),
        ),
    ];
    let mut m = Mock::new(SHORT, steps);
    assert_eq!(
        run(&mut m, &put(&data), &ENVELOPE, 16).unwrap(),
        (vec![], 0x6985)
    );
}

#[test]
fn the_default_policy_chains_and_the_envelope_policy_does_not() {
    // constructed: the same 300-byte command, the same transport, only the policy differs.
    let data = payload(300);
    assert_eq!(Policy::DEFAULT.oversize, Oversize::Chain);
    let chain = vec![
        (cat(&[&h("10 DB 3F FF FF"), &data[..255]]), ok(h("90 00"))),
        (cat(&[&h("00 DB 3F FF 2D"), &data[255..]]), ok(h("90 00"))),
    ];
    let mut m = Mock::new(SHORT, chain);
    assert_eq!(run(&mut m, &put(&data), &D, 16).unwrap(), (vec![], 0x9000));
}

#[test]
fn chaining_never_forbids_the_envelope_split_too_and_sends_nothing() {
    // constructed: an empty script, so any command panics.
    let data = payload(300);
    let mut m = Mock::new(SHORT, vec![]);
    let policy = ENVELOPE.with_chaining(Chaining::Never);
    assert_eq!(
        run(&mut m, &put(&data), &policy, 16),
        Err(Error::ChainingNotAllowed { data_len: 300 })
    );
}

#[test]
fn a_command_that_fits_one_apdu_is_not_wrapped_in_an_envelope() {
    // constructed: 255 bytes go short, and 300 bytes go extended on an extended transport.
    let data = payload(255);
    let mut m = Mock::new(
        SHORT,
        vec![(cat(&[&h("00 DB 3F FF FF"), &data]), ok(h("90 00")))],
    );
    assert_eq!(
        run(&mut m, &put(&data), &ENVELOPE, 16).unwrap(),
        (vec![], 0x9000)
    );

    let data = payload(300);
    let mut m = Mock::new(
        Capabilities::EXTENDED_APDU,
        vec![(cat(&[&h("00 DB 3F FF 00 01 2C"), &data]), ok(h("90 00")))],
    );
    assert_eq!(
        run(&mut m, &put(&data), &ENVELOPE, 16).unwrap(),
        (vec![], 0x9000)
    );
}

#[test]
fn an_envelope_exchange_follows_61xx_with_get_response_of_the_same_cla() {
    // constructed: GET RESPONSE after the last ENVELOPE repeats the ENVELOPE's CLA.
    let data = payload(300);
    let apdu = extended_bytes(&put(&data));
    let mut steps = envelope_steps(&apdu, None, "61 03");
    steps.push((h("00 C0 00 00 03"), ok(h("AA BB CC 90 00"))));
    let mut m = Mock::new(SHORT, steps);
    assert_eq!(
        run(&mut m, &put(&data), &ENVELOPE, 16).unwrap(),
        (h("AA BB CC"), 0x9000)
    );
}

#[test]
fn a_6cxx_after_the_last_envelope_sends_the_whole_string_again_with_le_sw2() {
    // constructed: the re-issued command is the enveloped one, so every ENVELOPE goes again, with Le = SW2 inside
    // the string and on the last ENVELOPE.
    let data = payload(300);
    let cmd = put(&data).with_le(256);
    let first = envelope_steps(&extended_bytes(&cmd), Some(0x00), "6C 04");
    let again = envelope_steps(
        &extended_bytes(&put(&data).with_le(4)),
        Some(0x04),
        "01 02 03 04 90 00",
    );
    let mut m = Mock::new(SHORT, first.into_iter().chain(again).collect());
    assert_eq!(
        run(&mut m, &cmd, &ENVELOPE, 16).unwrap(),
        (h("01 02 03 04"), 0x9000)
    );
}

#[test]
fn a_second_6cxx_after_an_envelope_string_is_an_error_and_a_middle_one_is_not_resent() {
    // constructed.
    let data = payload(300);
    let cmd = put(&data).with_le(256);
    let first = envelope_steps(&extended_bytes(&cmd), Some(0x00), "6C 04");
    let again = envelope_steps(&extended_bytes(&put(&data).with_le(4)), Some(0x04), "6C 02");
    let mut m = Mock::new(SHORT, first.into_iter().chain(again).collect());
    assert_eq!(
        run(&mut m, &cmd, &ENVELOPE, 16),
        Err(Error::RepeatedWrongLe { sw2: 2 })
    );
    // A `6Cxx` to a segment that is not the last is a status like any other.
    let mut steps = envelope_steps(&extended_bytes(&cmd), Some(0x00), "90 00");
    steps.truncate(1);
    steps[0].1 = ok(h("6C 04"));
    let mut m = Mock::new(SHORT, steps);
    assert_eq!(run(&mut m, &cmd, &ENVELOPE, 16).unwrap(), (vec![], 0x6C04));
}

#[test]
fn the_envelope_uses_the_command_cla_and_keeps_it_in_the_encapsulated_apdu() {
    // constructed: CLA `0C` appears on every ENVELOPE and inside the APDU.
    let data = payload(300);
    let cmd = Command::new(0x0C, 0xDB, 0x3F, 0xFF).with_data(&data);
    let apdu = extended_bytes(&cmd);
    assert_eq!(apdu[0], 0x0C);
    let steps = vec![
        (cat(&[&h("0C C2 00 00 FF"), &apdu[..255]]), ok(h("90 00"))),
        (cat(&[&h("0C C2 00 00 34"), &apdu[255..]]), ok(h("90 00"))),
    ];
    let mut m = Mock::new(SHORT, steps);
    assert_eq!(run(&mut m, &cmd, &ENVELOPE, 16).unwrap(), (vec![], 0x9000));
}

#[test]
fn an_envelope_refusal_happens_before_anything_is_sent() {
    // constructed: empty scripts. Le 1000 cannot be carried by a short ENVELOPE; 65536 data
    // bytes do not fit even the extended encoding; max_command 5 leaves no room for a segment.
    let data = payload(300);
    let mut m = Mock::new(SHORT, vec![]);
    assert_eq!(
        run(&mut m, &put(&data).with_le(1000), &ENVELOPE, 16),
        Err(Error::Apdu(apdu_core::Error::LeOutOfRange {
            le: 1000,
            max: 256
        }))
    );
    let big = payload(65_536);
    let mut m = Mock::new(SHORT, vec![]);
    assert!(matches!(
        run(&mut m, &put(&big), &ENVELOPE, 16),
        Err(Error::Apdu(apdu_core::Error::DataTooLong {
            len: 65_536,
            ..
        }))
    ));
    let mut m = Mock::new(SHORT.with_max_command(5), vec![]);
    assert!(matches!(
        run(&mut m, &put(&data), &ENVELOPE, 16),
        Err(Error::CommandTooLarge { max: 5, .. })
    ));
}

#[test]
fn a_small_command_limit_shortens_the_envelope_segments() {
    // constructed: max_command 100 leaves 94 bytes per ENVELOPE (header, Lc and Le take 6).
    let data = payload(150);
    let apdu = extended_bytes(&put(&data));
    assert_eq!(apdu.len(), 157);
    let steps = vec![
        (cat(&[&h("00 C2 00 00 5E"), &apdu[..94]]), ok(h("90 00"))),
        (cat(&[&h("00 C2 00 00 3F"), &apdu[94..]]), ok(h("90 00"))),
    ];
    let mut m = Mock::new(SHORT.with_max_command(100), steps);
    assert_eq!(
        run(&mut m, &put(&data), &ENVELOPE, 16).unwrap(),
        (vec![], 0x9000)
    );
}

// ---- the form of a 6Cxx resend (ISO/IEC 7816-4:2005 §5.1.3: "as short Le field") --------

#[test]
fn a_6cxx_resend_is_short_when_the_command_fits_the_short_form() {
    // constructed: Le 1000 forces the extended form; SW2 is a short Le, so the resend is short.
    let data = payload(10);
    let cmd = Command::new(0x00, 0xCA, 0x01, 0x02)
        .with_data(&data)
        .with_le(1000);
    let steps = vec![
        (
            cat(&[&h("00 CA 01 02 00 00 0A"), &data, &h("03 E8")]),
            ok(h("6C 20")),
        ),
        (
            cat(&[&h("00 CA 01 02 0A"), &data, &h("20")]),
            ok(h("AA 90 00")),
        ),
    ];
    let mut m = Mock::new(Capabilities::EXTENDED_APDU, steps);
    assert_eq!(run(&mut m, &cmd, &D, 16).unwrap(), (h("AA"), 0x9000));
}

#[test]
fn a_6cxx_resend_of_an_extended_lc_command_stays_extended() {
    // constructed: 300 data bytes cannot take a short Lc, and short and extended fields are not
    // mixed, so the Le of the resend is two bytes. The standard gives no form for this case.
    let data = payload(300);
    let cmd = put(&data).with_le(1000);
    let steps = vec![
        (
            cat(&[&h("00 DB 3F FF 00 01 2C"), &data, &h("03 E8")]),
            ok(h("6C 20")),
        ),
        (
            cat(&[&h("00 DB 3F FF 00 01 2C"), &data, &h("00 20")]),
            ok(h("AA 90 00")),
        ),
    ];
    let mut m = Mock::new(Capabilities::EXTENDED_APDU, steps);
    assert_eq!(run(&mut m, &cmd, &D, 16).unwrap(), (h("AA"), 0x9000));
}

// ---- 6883 and 6884 on a command of a chain (ISO/IEC 7816-4:2005 §5.1.1.1) ----------------

#[test]
fn the_chain_errors_named_by_the_standard_are_returned_and_stop_the_chain() {
    // constructed: `6883` (last command expected) and `6884` (chaining not supported) are
    // statuses, not errors; the script has one command, so a second would panic in the mock.
    for sw in ["68 83", "68 84"] {
        let data = payload(300);
        let steps = vec![(cat(&[&h("10 87 07 9A FF"), &data[..255]]), ok(h(sw)))];
        let mut m = Mock::new(SHORT, steps);
        let (bytes, status) = run(&mut m, &ga(&data), &D, 16).unwrap();
        assert_eq!(bytes, Vec::<u8>::new());
        assert_eq!(status, u16::from_be_bytes(h(sw).try_into().unwrap()));
    }
}
