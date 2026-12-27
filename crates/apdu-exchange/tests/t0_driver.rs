//! The T=0 APDU driver against ISO/IEC 7816-3:2006 §12.2.2 to §12.2.8.
//!
//! The standard gives no byte-level example, so every exchange here is `constructed`: the card's characters are
//! written out as literals, the bytes the driver must send are listed in full, and a test fails if either the
//! sent bytes or the characters consumed differ. Parity, guard time and `WT` are the caller's and are not simulated.

use apdu_core::{ChannelSupport, Command, StatusWord};
use apdu_exchange::t0::{Event, Step, T0Error};
use apdu_exchange::t0_driver::{DriverError, GetResponseLe, T0Driver, T0Options};
use apdu_exchange::{Chaining, GetResponseCla, Policy, WrongLe};

/// What a run produced: the result and every byte string the driver asked to send, in order.
struct Run {
    result: Result<(Vec<u8>, StatusWord), DriverError>,
    sent: Vec<Vec<u8>>,
}

/// Runs the driver against a card that answers with exactly `chars`, in order. Panics if the driver wants a
/// character the script does not have, or leaves some unread.
fn run(command: Command<'_>, opts: T0Options, chars: &[u8], out_len: usize) -> Run {
    let mut scratch = vec![0u8; 70_000];
    let mut drv = match T0Driver::new(command, opts, &mut scratch) {
        Ok(d) => d,
        Err(e) => {
            return Run {
                result: Err(e),
                sent: vec![],
            };
        }
    };
    let (mut tx, mut out) = ([0u8; 260], vec![0u8; out_len]);
    let mut sent = Vec::new();
    let mut next = 0;
    let mut event = Event::Start;
    let result = loop {
        match drv.step(event, &mut tx, &mut out) {
            Err(e) => break Err(e),
            Ok(Step::Done { data_len, sw }) => break Ok((out[..data_len].to_vec(), sw)),
            Ok(Step::Send { len }) => sent.push(tx[..len].to_vec()),
            Ok(Step::Receive) => {}
        }
        let c = *chars
            .get(next)
            .unwrap_or_else(|| panic!("the driver wants character {next} and the script has none"));
        next += 1;
        event = Event::Character(c);
    };
    if result.is_ok() {
        assert_eq!(
            next,
            chars.len(),
            "the card had characters the driver never read"
        );
    }
    Run { result, sent }
}

fn ok(r: &Run) -> (&[u8], StatusWord) {
    match &r.result {
        Ok((d, sw)) => (d, *sw),
        Err(e) => panic!("expected a response, got {e:?}"),
    }
}

const SW_OK: [u8; 2] = [0x90, 0x00];
const D: T0Options = T0Options::DEFAULT;

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn min_ne_nx() -> T0Options {
    D.with_get_response_le(GetResponseLe::MinNeNx)
}

// --- case 1, 2S, 3S -----------------------------------------------------------------------------------

#[test]
fn case_1_is_one_header_and_the_status() {
    // §12.2.2
    let r = run(Command::new(0x00, 0x44, 1, 2), D, &SW_OK, 0);
    assert_eq!(r.sent, [vec![0x00, 0x44, 1, 2, 0x00]]);
    assert_eq!(ok(&r), (&[][..], StatusWord(0x9000)));
}

#[test]
fn case_2s_reads_ne_bytes_and_the_status() {
    // §12.2.3, case 2S.1: "Ne data bytes SW1 SW2" mapped without change.
    let chars = cat(&[&[0xB0], &[1, 2, 3, 4], &SW_OK]);
    let r = run(Command::new(0x00, 0xB0, 0, 0).with_le(4), D, &chars, 4);
    assert_eq!(r.sent, [vec![0x00, 0xB0, 0, 0, 4]]);
    assert_eq!(ok(&r), (&[1, 2, 3, 4][..], StatusWord(0x9000)));
}

#[test]
fn case_2s_6c_resends_the_same_command_with_p3_sw2() {
    // §12.2.3, case 2S.3: Na <= Ne, "the card shall be ready to receive the same command TPDU with P3 = SW2".
    let chars = cat(&[&[0x6C, 0x04], &[0xB0], &[9, 8, 7, 6], &SW_OK]);
    let r = run(Command::new(0x00, 0xB0, 5, 6).with_le(16), D, &chars, 16);
    assert_eq!(
        r.sent,
        [vec![0x00, 0xB0, 5, 6, 16], vec![0x00, 0xB0, 5, 6, 4]]
    );
    assert_eq!(ok(&r), (&[9, 8, 7, 6][..], StatusWord(0x9000)));
}

#[test]
fn case_2s_6c_with_na_above_ne_keeps_only_the_first_ne_bytes() {
    // §12.2.3, case 2S.3: "If Na > Ne ... keeping only the first Ne bytes ... and the two status bytes".
    let chars = cat(&[&[0x6C, 0x04], &[0xB0], &[9, 8, 7, 6], &SW_OK]);
    let r = run(Command::new(0x00, 0xB0, 0, 0).with_le(2), D, &chars, 4);
    assert_eq!(r.sent[1], [0x00, 0xB0, 0, 0, 4]);
    assert_eq!(ok(&r), (&[9, 8][..], StatusWord(0x9000)));
}

#[test]
fn case_2s_6c00_resends_with_p3_zero_for_256() {
    // §12.2.3: SW2 encodes Na from 1 to 256, '00' means 256.
    let mut chars = vec![0x6C, 0x00, 0xB0];
    chars.extend(std::iter::repeat_n(0x5A, 256));
    chars.extend(SW_OK);
    let r = run(Command::new(0, 0xB0, 0, 0).with_le(256), D, &chars, 256);
    assert_eq!(r.sent[1], [0, 0xB0, 0, 0, 0]);
    assert_eq!(ok(&r).0.len(), 256);
}

#[test]
fn a_6c_is_resent_once_and_report_sends_nothing() {
    // The single retry and Policy::wrong_le are this crate's (the standard says the card "shall be ready").
    let c = Command::new(0, 0xB0, 0, 0).with_le(16);
    let r = run(c, D, &[0x6C, 0x04, 0x6C, 0x03], 16);
    assert_eq!(r.sent.len(), 2);
    assert_eq!(ok(&r).1, StatusWord(0x6C03));
    let report = D.with_policy(Policy::DEFAULT.with_wrong_le(WrongLe::Report));
    let r = run(c, report, &[0x6C, 0x04], 16);
    assert_eq!(r.sent.len(), 1);
    assert_eq!(ok(&r).1, StatusWord(0x6C04));
}

#[test]
fn case_3s_sends_the_data_after_the_ack() {
    // §12.2.4
    let chars = cat(&[&[0xDA], &SW_OK]);
    let r = run(
        Command::new(0, 0xDA, 0, 0).with_data(&[7, 8, 9]),
        D,
        &chars,
        0,
    );
    assert_eq!(r.sent, [vec![0, 0xDA, 0, 0, 3], vec![7, 8, 9]]);
    assert_eq!(ok(&r), (&[][..], StatusWord(0x9000)));
}

#[test]
fn a_61xx_to_a_case_3_command_is_returned_not_followed() {
    // Table 14: in cases 1 and 3 "the card should not use such a value"; no GET RESPONSE is defined for them.
    let chars = cat(&[&[0xDA], &[0x61, 0x05]]);
    let r = run(Command::new(0, 0xDA, 0, 0).with_data(&[7]), D, &chars, 8);
    assert_eq!(r.sent.len(), 2);
    assert_eq!(ok(&r).1, StatusWord(0x6105));
}

// --- case 4S ------------------------------------------------------------------------------------------

fn case4(le: u32) -> Command<'static> {
    Command::new(0x00, 0x88, 0, 0)
        .with_data(&[0xAA, 0xBB])
        .with_le(le)
}

#[test]
fn case_4s_61xx_is_followed_by_get_response_with_sw2() {
    // §12.2.5, case 4S.3: the Le is cut off; GET RESPONSE follows `61 08`.
    let chars = cat(&[
        &[0x88],
        &[0x61, 0x08],
        &[0xC0],
        &[1, 2, 3, 4, 5, 6, 7, 8],
        &SW_OK,
    ]);
    let r = run(case4(8), D, &chars, 8);
    assert_eq!(
        r.sent,
        [
            vec![0, 0x88, 0, 0, 2],
            vec![0xAA, 0xBB],
            vec![0, 0xC0, 0, 0, 8]
        ]
    );
    assert_eq!(ok(&r), (&[1, 2, 3, 4, 5, 6, 7, 8][..], StatusWord(0x9000)));
}

#[test]
fn case_4s_9000_is_followed_by_get_response_with_p3_ne() {
    // §12.2.5, case 4S.2: "ready to receive a GET RESPONSE command TPDU with P3 = C(n)"
    let chars = cat(&[&[0x88], &SW_OK, &[0xC0], &[1, 2, 3, 4, 5], &SW_OK]);
    let r = run(case4(5), D, &chars, 5);
    assert_eq!(r.sent[2], [0, 0xC0, 0, 0, 5]);
    assert_eq!(ok(&r), (&[1, 2, 3, 4, 5][..], StatusWord(0x9000)));
}

#[test]
fn case_4s_with_le_256_asks_for_p3_zero() {
    // C(n) = '00' for Ne = 256.
    let mut chars = cat(&[&[0x88], &SW_OK, &[0xC0]]);
    chars.extend(std::iter::repeat_n(0x11, 256));
    chars.extend(SW_OK);
    let r = run(case4(256), D, &chars, 256);
    assert_eq!(r.sent[2], [0, 0xC0, 0, 0, 0]);
    assert_eq!(ok(&r).0.len(), 256);
}

#[test]
fn case_4s_first_status_6x_other_than_61_62_63_is_returned_unchanged() {
    // §12.2.5, case 4S.1: SW1 = '6X' except '61', '62', '63'. 6C included: it is a 6X.
    for sw in [
        [0x6A, 0x82],
        [0x69, 0x85],
        [0x6C, 0x08],
        [0x67, 0x00],
        [0x6D, 0x00],
    ] {
        let chars = cat(&[&[0x88], &sw]);
        let r = run(case4(8), D, &chars, 8);
        assert_eq!(r.sent.len(), 2, "{sw:02X?}");
        assert_eq!(ok(&r).1, StatusWord(u16::from_be_bytes(sw)));
    }
}

#[test]
fn case_4s_62_63_and_other_9x_are_returned_unchanged() {
    // §12.2.5, case 4S.4
    for sw in [[0x62, 0x82], [0x63, 0xC2], [0x90, 0x04], [0x9F, 0x00]] {
        let chars = cat(&[&[0x88], &sw]);
        let r = run(case4(8), D, &chars, 8);
        assert_eq!(r.sent.len(), 2, "{sw:02X?}");
        assert_eq!(ok(&r).1, StatusWord(u16::from_be_bytes(sw)));
    }
}

#[test]
fn case_4s_get_response_answered_6c_continues_as_case_2s_3() {
    // §12.2.5, case 4S.2: "the process shall continue according to cases 2S.1, 2S.2, 2S.3 and 2S.4".
    let chars = cat(&[&[0x88], &SW_OK, &[0x6C, 0x03], &[0xC0], &[1, 2, 3], &SW_OK]);
    let r = run(case4(5), D, &chars, 5);
    assert_eq!(r.sent[2], [0, 0xC0, 0, 0, 5]);
    assert_eq!(r.sent[3], [0, 0xC0, 0, 0, 3]);
    assert_eq!(ok(&r), (&[1, 2, 3][..], StatusWord(0x9000)));
    // and 2S.3 cuts at Ne when Na is larger
    let chars = cat(&[
        &[0x88],
        &SW_OK,
        &[0x6C, 0x04],
        &[0xC0],
        &[1, 2, 3, 4],
        &SW_OK,
    ]);
    let r = run(case4(2), D, &chars, 4);
    assert_eq!(ok(&r), (&[1, 2][..], StatusWord(0x9000)));
}

#[test]
fn a_6c_after_get_response_for_61xx_is_not_resent() {
    // 4S.3 maps the second response "without any change"; the existing exchange also declines this resend.
    let chars = cat(&[&[0x88], &[0x61, 0x04], &[0x6C, 0x02]]);
    let r = run(case4(8), D, &chars, 8);
    assert_eq!(r.sent.len(), 3);
    assert_eq!(ok(&r).1, StatusWord(0x6C02));
}

// --- GET RESPONSE under the two rules -----------------------------------------------------------------

#[test]
fn sw2_rule_follows_61xx_to_the_end_and_never_cuts_at_ne() {
    // ISO/IEC 7816-4:2005 §5.1.3, SP 800-73-5 Part 2 §4.2.6: Le = SW2 while 61xx; 4 bytes arrive for an Ne of 3.
    let chars = cat(&[
        &[0x88],
        &[0x61, 0x02],
        &[0xC0],
        &[1, 2],
        &[0x61, 0x02],
        &[0xC0],
        &[3, 4],
        &SW_OK,
    ]);
    let r = run(case4(3), D, &chars, 8);
    assert_eq!(r.sent[2], [0, 0xC0, 0, 0, 2]);
    assert_eq!(r.sent[3], [0, 0xC0, 0, 0, 2]);
    assert_eq!(ok(&r), (&[1, 2, 3, 4][..], StatusWord(0x9000)));
}

#[test]
fn min_rule_sends_p3_min_nx_nm_and_stops_at_ne() {
    // §12.2.5 case 4S.3 / §12.2.6 d): P3 = min(Nx, Nm), Nm = Ne less what was received.
    let chars = cat(&[
        &[0x88],
        &[0x61, 0x02],
        &[0xC0],
        &[1, 2],
        &[0x61, 0x05],
        &[0xC0],
        &[3],
        &SW_OK,
    ]);
    let r = run(case4(3), min_ne_nx(), &chars, 8);
    assert_eq!(r.sent[2], [0, 0xC0, 0, 0, 2]);
    assert_eq!(r.sent[3], [0, 0xC0, 0, 0, 1]);
    assert_eq!(ok(&r), (&[1, 2, 3][..], StatusWord(0x9000)));
}

#[test]
fn min_rule_with_nm_zero_returns_the_trailer_of_the_last_tpdu() {
    // §12.2.6 d): "If Nm = 0, then the response APDU shall be the concatenation ... together with the trailer of
    // the last received response TPDU."
    let chars = cat(&[&[0x88], &[0x61, 0x03], &[0xC0], &[1, 2, 3], &[0x61, 0x09]]);
    let r = run(case4(3), min_ne_nx(), &chars, 8);
    assert_eq!(r.sent.len(), 3);
    assert_eq!(ok(&r), (&[1, 2, 3][..], StatusWord(0x6109)));
}

#[test]
fn the_get_response_limit_is_enforced_and_zero_forbids_it() {
    let limited = D.with_policy(Policy::DEFAULT.with_max_get_response(1));
    let chars = cat(&[&[0x88], &[0x61, 0x01], &[0xC0], &[1], &[0x61, 0x01]]);
    let r = run(case4(8), limited, &chars, 8);
    assert_eq!(r.result, Err(DriverError::GetResponseLimit { limit: 1 }));
    let none = D.with_policy(Policy::DEFAULT.with_max_get_response(0));
    let r = run(case4(8), none, &cat(&[&[0x88], &[0x61, 0x01]]), 8);
    assert_eq!(r.result, Err(DriverError::GetResponseLimit { limit: 0 }));
}

#[test]
fn get_response_cla_follows_the_command_or_is_fixed() {
    let c = Command::new(0x0C, 0x88, 0, 0).with_data(&[1]).with_le(2);
    let chars = cat(&[&[0x88], &[0x61, 0x02], &[0xC0], &[1, 2], &SW_OK]);
    let r = run(c, D, &chars, 2);
    assert_eq!(r.sent[2], [0x0C, 0xC0, 0, 0, 2]);
    let fixed = D.with_policy(Policy::DEFAULT.with_get_response_cla(GetResponseCla::Fixed(0x00)));
    let r = run(c, fixed, &chars, 2);
    assert_eq!(r.sent[2], [0x00, 0xC0, 0, 0, 2]);
}

// --- extended cases -----------------------------------------------------------------------------------

#[test]
fn case_2e_1_ne_up_to_256_is_case_2s() {
    // §12.2.6, case 2E.1: Ne from '0001' to '0100' maps with P3 = C(7).
    let mut chars = vec![0xB0];
    chars.extend(std::iter::repeat_n(0x77, 256));
    chars.extend(SW_OK);
    let r = run(Command::new(0, 0xB0, 0, 0).with_le(256), D, &chars, 256);
    assert_eq!(r.sent, [vec![0, 0xB0, 0, 0, 0]]);
}

#[test]
fn case_2e_2_asks_p3_zero_then_get_response_while_61xx() {
    // §12.2.6, case 2E.2 and d): Ne 300; 256 bytes then `61 2C` (44), GET RESPONSE with min(Nx, Nm) = 44.
    let mut chars = vec![0xB0];
    chars.extend(std::iter::repeat_n(0x01, 256));
    chars.extend([0x61, 0x2C, 0xC0]);
    chars.extend(std::iter::repeat_n(0x02, 44));
    chars.extend(SW_OK);
    let c = Command::new(0, 0xB0, 0, 0).with_le(300);
    for opts in [D, min_ne_nx()] {
        let r = run(c, opts, &chars, 300);
        assert_eq!(r.sent, [vec![0, 0xB0, 0, 0, 0], vec![0, 0xC0, 0, 0, 0x2C]]);
        let (data, sw) = ok(&r);
        assert_eq!(
            (data.len(), data[255], data[256], sw),
            (300, 1, 2, StatusWord(0x9000))
        );
    }
}

#[test]
fn case_2e_2_nm_caps_the_get_response_under_the_min_rule() {
    // §12.2.6 d): Ne 260, `61 00` (Nx = 256): P3 = min(256, 4) = 4. The Sw2 rule asks 256.
    let mut chars = vec![0xB0];
    chars.extend(std::iter::repeat_n(0x01, 256));
    chars.extend([0x61, 0x00, 0xC0, 9, 9, 9, 9]);
    chars.extend(SW_OK);
    let c = Command::new(0, 0xB0, 0, 0).with_le(260);
    let r = run(c, min_ne_nx(), &chars, 260);
    assert_eq!(r.sent[1], [0, 0xC0, 0, 0, 4]);
    assert_eq!(ok(&r).0.len(), 260);
}

#[test]
fn case_2e_2_256_bytes_and_9000_is_the_whole_response() {
    // §12.2.6 c): "the card has no more than 256 data bytes, and/or does not support GET RESPONSE".
    let mut chars = vec![0xB0];
    chars.extend(std::iter::repeat_n(0x01, 256));
    chars.extend(SW_OK);
    let r = run(Command::new(0, 0xB0, 0, 0).with_le(65_536), D, &chars, 256);
    assert_eq!(r.sent.len(), 1);
    assert_eq!(ok(&r).0.len(), 256);
}

#[test]
fn case_2e_2_6700_and_6c_follow_2s() {
    // §12.2.6 a) and b)
    let c = Command::new(0, 0xB0, 0, 0).with_le(1000);
    let r = run(c, D, &[0x67, 0x00], 256);
    assert_eq!(ok(&r).1, StatusWord(0x6700));
    let chars = cat(&[&[0x6C, 0x03], &[0xB0], &[1, 2, 3], &SW_OK]);
    let r = run(c, D, &chars, 256);
    assert_eq!(r.sent[1], [0, 0xB0, 0, 0, 3]);
    assert_eq!(ok(&r), (&[1, 2, 3][..], StatusWord(0x9000)));
}

#[test]
fn case_4e_1_cuts_le_and_asks_p3_zero_when_ne_is_above_256() {
    // §12.2.8, case 4E.1 b): Ne > 256: GET RESPONSE with P3 = '00', then case 2E.2.
    let mut chars = vec![0x88];
    chars.extend(SW_OK);
    chars.push(0xC0);
    chars.extend(std::iter::repeat_n(0x03, 256));
    chars.extend(SW_OK);
    let r = run(case4(1000), D, &chars, 256);
    assert_eq!(r.sent[0], [0, 0x88, 0, 0, 2]);
    assert_eq!(r.sent[2], [0, 0xC0, 0, 0, 0]);
    assert_eq!(ok(&r).0.len(), 256);
}

#[test]
fn case_4e_1_ne_up_to_256_follows_4s() {
    // §12.2.8, case 4E.1 b): Ne <= 256: P3 = C(n).
    let chars = cat(&[&[0x88], &SW_OK, &[0xC0], &[1, 2, 3], &SW_OK]);
    let r = run(case4(3), D, &chars, 3);
    assert_eq!(r.sent[2], [0, 0xC0, 0, 0, 3]);
}

#[test]
fn case_4e_1_61xx_continues_as_case_2e_2_d() {
    // §12.2.8, case 4E.1 c)
    let chars = cat(&[&[0x88], &[0x61, 0x02], &[0xC0], &[1, 2], &SW_OK]);
    let r = run(case4(1000), min_ne_nx(), &chars, 1000);
    assert_eq!(r.sent[2], [0, 0xC0, 0, 0, 2]);
}

fn big(n: usize) -> Vec<u8> {
    (0..n).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

/// The extended-form encoding of a command with Nc bytes, written out by hand (header, `00`, Lc, data).
fn extended_form(cla: u8, ins: u8, data: &[u8]) -> Vec<u8> {
    let mut v = vec![cla, ins, 0x01, 0x02, 0x00];
    v.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
    v.extend(data);
    v
}

#[test]
fn case_3e_2_goes_in_envelopes_of_at_most_255_bytes() {
    // §12.2.7, case 3E.2: segments of less than 256 bytes in consecutive ENVELOPE TPDUs, `9000` to each but the last.
    let data = big(300);
    let whole = extended_form(0x00, 0xDA, &data);
    assert_eq!(whole.len(), 307);
    let chars = cat(&[&[0xC2], &SW_OK, &[0xC2], &SW_OK]);
    let c = Command::new(0x00, 0xDA, 1, 2).with_data(&data);
    let r = run(c, D, &chars, 0);
    assert_eq!(
        r.sent,
        [
            vec![0x00, 0xC2, 0, 0, 255],
            whole[..255].to_vec(),
            vec![0x00, 0xC2, 0, 0, 52],
            whole[255..].to_vec()
        ]
    );
    assert_eq!(ok(&r), (&[][..], StatusWord(0x9000)));
}

#[test]
fn case_3e_2_6d00_to_the_first_envelope_is_returned_unchanged() {
    // §12.2.7: "SW1 SW2 = '6D00' ... mapped onto the response APDU without any change"
    let data = big(300);
    let r = run(
        Command::new(0, 0xDA, 1, 2).with_data(&data),
        D,
        &[0x6D, 0x00],
        0,
    );
    assert_eq!(r.sent.len(), 1);
    assert_eq!(ok(&r).1, StatusWord(0x6D00));
}

#[test]
fn case_3e_2_a_failure_of_a_middle_segment_ends_the_command() {
    // Not in the standard (it speaks of '9000' to the first only): any status but 9000 before the last segment
    // is the status of the APDU. Three segments: 600 + 7 bytes.
    let data = big(600);
    let chars = cat(&[&[0xC2], &SW_OK, &[0xC2], &[0x6A, 0x80]]);
    let r = run(Command::new(0, 0xDA, 1, 2).with_data(&data), D, &chars, 0);
    assert_eq!(r.sent.len(), 4);
    assert_eq!(ok(&r).1, StatusWord(0x6A80));
}

#[test]
fn case_3e_2_the_status_of_the_last_envelope_is_the_response() {
    // §12.2.7: "The response TPDU corresponding to the last ENVELOPE command is mapped ... without any change."
    let data = big(300);
    let chars = cat(&[&[0xC2], &SW_OK, &[0xC2], &[0x63, 0xC2]]);
    let r = run(Command::new(0, 0xDA, 1, 2).with_data(&data), D, &chars, 0);
    assert_eq!(ok(&r).1, StatusWord(0x63C2));
}

#[test]
fn case_4e_2_envelopes_then_get_response_with_the_le_cut_off() {
    // §12.2.8, case 4E.2: "continue according to case 3E.2 ... until the command APDU has been completely
    // transmitted. It shall then continue as ... case 4E.1 a), b), c) and d)."
    let data = big(300);
    let whole = extended_form(0x00, 0xDA, &data);
    let chars = cat(&[
        &[0xC2],
        &SW_OK,
        &[0xC2],
        &SW_OK,
        &[0xC0],
        &[1, 2, 3],
        &SW_OK,
    ]);
    let c = Command::new(0x00, 0xDA, 1, 2).with_data(&data).with_le(3);
    let r = run(c, D, &chars, 3);
    assert_eq!(r.sent[1], whole[..255]);
    assert_eq!(r.sent[3], whole[255..]);
    assert_eq!(r.sent[4], [0x00, 0xC0, 0, 0, 3]);
    assert_eq!(ok(&r), (&[1, 2, 3][..], StatusWord(0x9000)));
}

#[test]
fn case_4e_2_a_61xx_to_the_last_envelope_continues_as_2e_2_d() {
    let data = big(256);
    let chars = cat(&[
        &[0xC2],
        &SW_OK,
        &[0xC2],
        &[0x61, 0x02],
        &[0xC0],
        &[5, 6],
        &SW_OK,
    ]);
    let c = Command::new(0, 0xDA, 1, 2).with_data(&data).with_le(2);
    let r = run(c, D, &chars, 2);
    assert_eq!(r.sent.last().unwrap(), &[0, 0xC0, 0, 0, 2]);
    assert_eq!(ok(&r).0, [5, 6]);
}

#[test]
fn case_4e_2_6x_to_the_last_envelope_is_returned() {
    // §12.2.8, case 4E.1 a)
    let data = big(256);
    let chars = cat(&[&[0xC2], &SW_OK, &[0xC2], &[0x69, 0x82]]);
    let c = Command::new(0, 0xDA, 1, 2).with_data(&data).with_le(2);
    let r = run(c, D, &chars, 2);
    assert_eq!(r.sent.len(), 4);
    assert_eq!(ok(&r).1, StatusWord(0x6982));
}

#[test]
fn exactly_255_bytes_is_not_an_envelope_and_256_is() {
    // §12.2.7: case 3E.1 is Nc from 1 to 255; 3E.2 is Nc > 255.
    let d255 = big(255);
    let r = run(
        Command::new(0, 0xDA, 0, 0).with_data(&d255),
        D,
        &cat(&[&[0xDA], &SW_OK]),
        0,
    );
    assert_eq!(r.sent[0], [0, 0xDA, 0, 0, 255]);
    let d256 = big(256);
    let r = run(
        Command::new(0, 0xDA, 0, 0).with_data(&d256),
        D,
        &cat(&[&[0xC2], &SW_OK, &[0xC2], &SW_OK]),
        0,
    );
    assert_eq!(r.sent[0], [0, 0xC2, 0, 0, 255]);
    // 7 + 256 = 263 bytes: 255 + 8
    assert_eq!(r.sent[2], [0, 0xC2, 0, 0, 8]);
}

#[test]
fn the_envelope_policy_scratch_and_limits_are_checked_before_anything_is_sent() {
    let data = big(300);
    let c = Command::new(0, 0xDA, 0, 0).with_data(&data);
    let never = D.with_policy(Policy::DEFAULT.with_chaining(Chaining::Never));
    let r = run(c, never, &[], 0);
    assert_eq!(
        r.result,
        Err(DriverError::ChainingNotAllowed { data_len: 300 })
    );
    assert_eq!(r.sent, Vec::<Vec<u8>>::new());
    let mut tiny = [0u8; 10];
    assert!(matches!(
        T0Driver::new(c, D, &mut tiny),
        Err(DriverError::Apdu(_))
    ));
    let huge = vec![0u8; 65_536];
    let r = run(Command::new(0, 0xDA, 0, 0).with_data(&huge), D, &[], 0);
    assert_eq!(r.result, Err(DriverError::DataTooLong(65_536)));
    let r = run(Command::new(0, 0xB0, 0, 0).with_le(65_537), D, &[], 0);
    assert_eq!(r.result, Err(DriverError::InvalidLe(65_537)));
    let r = run(Command::new(0, 0xB0, 0, 0).with_le(0), D, &[], 0);
    assert_eq!(r.result, Err(DriverError::InvalidLe(0)));
}

// --- the driver's own contract ------------------------------------------------------------------------

#[test]
fn header_errors_come_from_the_tpdu_layer() {
    let r = run(Command::new(0xFF, 0xB0, 0, 0), D, &[], 0);
    assert_eq!(r.result, Err(DriverError::Tpdu(T0Error::InvalidCla)));
    let r = run(Command::new(0, 0x6A, 0, 0), D, &[], 0);
    assert_eq!(r.result, Err(DriverError::Tpdu(T0Error::InvalidIns(0x6A))));
}

#[test]
fn a_response_buffer_too_small_for_the_next_tpdu_is_reported_with_the_total() {
    // 2 bytes arrive, then GET RESPONSE wants 8 more into a buffer of 8: 2 + 8 = 10 are needed in all.
    let chars = cat(&[&[0x88], &[0x61, 0x02], &[0xC0], &[1, 2], &[0x61, 0x08]]);
    let r = run(case4(8), D, &chars, 8);
    assert_eq!(
        r.result,
        Err(DriverError::ResponseBufferTooSmall {
            needed: 10,
            available: 8
        })
    );
}

#[test]
fn events_out_of_order_are_refused_and_a_refusal_does_not_end_the_command() {
    let mut scratch = [0u8; 0];
    let mut d = T0Driver::new(Command::new(0, 0x44, 0, 0), D, &mut scratch).unwrap();
    let (mut tx, mut out) = ([0u8; 260], [0u8; 4]);
    assert_eq!(
        d.step(Event::Character(0x90), &mut tx, &mut out),
        Err(DriverError::Tpdu(T0Error::NoTransaction))
    );
    assert_eq!(
        d.step(Event::Start, &mut tx, &mut out),
        Ok(Step::Send { len: 5 })
    );
    assert_eq!(
        d.step(Event::Start, &mut tx, &mut out),
        Err(DriverError::Tpdu(T0Error::Busy))
    );
    assert_eq!(
        d.step(Event::Character(0x90), &mut tx, &mut out),
        Ok(Step::Receive)
    );
    assert_eq!(
        d.step(Event::Character(0x00), &mut tx, &mut out),
        Ok(Step::Done {
            data_len: 0,
            sw: StatusWord(0x9000)
        })
    );
    assert_eq!(
        d.step(Event::Character(0x00), &mut tx, &mut out),
        Err(DriverError::Tpdu(T0Error::NoTransaction))
    );
}

#[test]
fn a_time_out_between_tpdus_is_the_card_showing_disapproval() {
    // §10.3.3: unresponsive. Here during the GET RESPONSE of a case 4S command.
    let mut scratch = [0u8; 0];
    let mut d = T0Driver::new(case4(2), D, &mut scratch).unwrap();
    let (mut tx, mut out) = ([0u8; 260], [0u8; 4]);
    d.step(Event::Start, &mut tx, &mut out).unwrap();
    d.step(Event::Character(0x88), &mut tx, &mut out).unwrap();
    d.step(Event::Character(0x61), &mut tx, &mut out).unwrap();
    assert_eq!(
        d.step(Event::Character(0x02), &mut tx, &mut out),
        Ok(Step::Send { len: 5 })
    );
    assert_eq!(
        d.step(Event::Timeout, &mut tx, &mut out),
        Err(DriverError::Tpdu(T0Error::Unresponsive))
    );
}

#[test]
fn procedure_bytes_inside_a_driven_get_response_work_like_any_tpdu() {
    // NULL bytes before the status and one-byte-at-a-time ACK on the GET RESPONSE (INS xor FF = 3F).
    let chars = cat(&[
        &[0x88],
        &[0x61, 0x02],
        &[0x60, 0x3F],
        &[1],
        &[0x3F],
        &[2],
        &SW_OK,
    ]);
    let r = run(case4(2), D, &chars, 2);
    assert_eq!(ok(&r), (&[1, 2][..], StatusWord(0x9000)));
}

#[test]
fn data_that_came_before_a_6c_is_discarded_with_the_aborted_tpdu() {
    // §12.2.3, case 2S.3: "the process is aborted"; the re-issued TPDU's Na bytes are the response, not byte 1 plus them.
    // ACK = INS xor FF moves one byte, so a status can follow data.
    let chars = cat(&[&[0x4F], &[1], &[0x6C, 0x03], &[0xB0], &[7, 8, 9], &SW_OK]);
    let r = run(Command::new(0, 0xB0, 0, 0).with_le(4), D, &chars, 8);
    assert_eq!(ok(&r), (&[7, 8, 9][..], StatusWord(0x9000)));
}

#[test]
fn the_cut_at_ne_of_a_resend_does_not_outlive_that_tpdu() {
    // Ne 1: the resent TPDU's 2 bytes are cut to 1 (2S.3); the GET RESPONSE after its `61 02` is a new TPDU and
    // is not cut. constructed.
    let chars = cat(&[
        &[0x6C, 0x02],
        &[0xB0],
        &[1, 2],
        &[0x61, 0x02],
        &[0xC0],
        &[3, 4],
        &SW_OK,
    ]);
    let r = run(Command::new(0, 0xB0, 0, 0).with_le(1), D, &chars, 8);
    assert_eq!(ok(&r), (&[1, 3, 4][..], StatusWord(0x9000)));
}

// --- short fields only and logical channels -------------------------------------------------------------

/// Builds the driver only: a refusal comes before anything is sent.
fn refusal(command: Command<'_>, opts: T0Options) -> Option<DriverError> {
    let mut scratch = [0u8; 600];
    T0Driver::new(command, opts, &mut scratch).err()
}

#[test]
fn short_fields_only_refuses_the_extended_cases() {
    // ISO/IEC 7816-3:2006 §12.1.3: cases 2E, 3E and 4E are for cards stating extended Lc and Le.
    let opts = D.with_policy(Policy::DEFAULT.with_short_fields_only(true));
    let data = [0u8; 256];
    let base = Command::new(0x00, 0xDB, 0x3F, 0xFF);
    let too_long = Some(DriverError::Apdu(apdu_core::Error::DataTooLong {
        len: 256,
        max: 255,
    }));
    assert_eq!(refusal(base.with_data(&data), opts), too_long);
    assert_eq!(refusal(base.with_data(&data).with_le(256), opts), too_long);
    let le = Some(DriverError::Apdu(apdu_core::Error::LeOutOfRange {
        le: 257,
        max: 256,
    }));
    assert_eq!(refusal(base.with_le(257), opts), le);
    assert_eq!(refusal(base.with_data(&data[..1]).with_le(257), opts), le);
    assert_eq!(
        refusal(base.with_data(&data[..255]).with_le(256), opts),
        None
    );
    // Without the restriction the same commands are planned.
    assert_eq!(refusal(base.with_data(&data), D), None);
    assert_eq!(refusal(base.with_le(257), D), None);
}

#[test]
fn the_driver_refuses_a_channel_the_policy_does_not_allow() {
    let opts = D.with_policy(Policy::DEFAULT.with_channels(ChannelSupport::BasicOnly));
    let command = Command::new(0x02, 0xB0, 0, 0);
    assert_eq!(
        refusal(command, opts),
        Some(DriverError::LogicalChannelNotAllowed { channel: 2 })
    );
    assert_eq!(refusal(command, D), None);
}
