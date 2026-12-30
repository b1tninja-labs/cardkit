//! TPDU level readers: the T=1 engine of `apdu-exchange` over `PC_to_RDR_XfrBlock`.
//!
//! Every byte string is `constructed`. T=1 blocks are NAD 00, PCB, LEN, INF, LRC (ISO/IEC
//! 7816-3:2006 §11.3), the LRC computed here by exclusive-or and not by the crate under test; the
//! CCID messages follow CCID 1.1 §6.1.4 and §6.2.1, the sequences §7.4.

mod common;

use apdu_core::Command;
use apdu_core::t1::{Edc, Params};
use apdu_exchange::t1::T1Error;
use apdu_exchange::{Buffers, Capabilities, Policy, Transmit, exchange};
use ccid_usb::{ApduLevel, Error, Reader, ReaderInfo, SetupError, T1Reader};
use common::{MockError, Script, Step, blob, blob_features_max, data_block, encode_command};

/// `dwFeatures` of a TPDU level reader: 000100BEh.
const TPDU: u32 = 0x0001_00BE;

fn info() -> ReaderInfo {
    ReaderInfo::from_tpdu_configuration(&blob_features_max(TPDU, 271)).unwrap()
}

fn block(pcb: u8, inf: &[u8]) -> Vec<u8> {
    let mut b = vec![0x00, pcb, u8::try_from(inf.len()).unwrap()];
    b.extend_from_slice(inf);
    b.push(b.iter().fold(0, |a, x| a ^ x));
    b
}

/// The host's `XfrBlock` carrying one block, `bBWI` `bwi`, `wLevelParameter` 0000h.
fn out(seq: u8, bwi: u8, tpdu: &[u8]) -> Step {
    Step::Out(encode_command(&ccid_usb::proto::Command {
        slot: 0,
        seq,
        body: ccid_usb::proto::CommandBody::XfrBlock {
            bwi,
            level_parameter: 0,
            data: tpdu,
        },
    }))
}

fn card(seq: u8, tpdu: &[u8]) -> Step {
    Step::In(data_block(0, seq, 0x00, 0x00, 0x00, tpdu))
}

/// A `DataBlock` with `bmCommandStatus` 1 and `error`.
fn failed(seq: u8, status: u8, error: u8) -> Step {
    Step::In(data_block(0, seq, status, error, 0x00, &[]))
}

/// S(IFS request) `FEh` and its response: the first exchange of a fresh reader.
fn ifs(seq: u8) -> [Step; 2] {
    [
        out(seq, 0, &block(0xC1, &[0xFE])),
        card(seq, &block(0xE1, &[0xFE])),
    ]
}

fn script(parts: impl IntoIterator<Item = Step>) -> Script {
    Script::new(parts.into_iter().collect())
}

const SELECT: [u8; 5] = [0x00, 0xA4, 0x04, 0x00, 0x00];

fn run<R>(steps: Vec<Step>, params: Params, f: impl FnOnce(&mut T1Reader<'_, Script>) -> R) -> R {
    let mut scratch = [0u8; 271];
    let reader = Reader::new(Script::new(steps), info(), &mut scratch);
    let mut t1 = T1Reader::new(reader, params).unwrap();
    let r = f(&mut t1);
    t1.into_reader().into_usb().finish();
    r
}

fn send(t1: &mut T1Reader<'_, Script>, command: &[u8]) -> Result<Vec<u8>, Error<MockError>> {
    let mut response = [0u8; 600];
    let n = t1.transmit(command, &mut response)?;
    Ok(response[..n].to_vec())
}

#[test]
fn a_tpdu_descriptor_is_read_only_by_the_tpdu_constructor() {
    let b = blob_features_max(TPDU, 271);
    let info = ReaderInfo::from_tpdu_configuration(&b).unwrap();
    assert_eq!(info.level, ApduLevel::Tpdu);
    assert_eq!(info.max_ifsd, 254);
    assert!(ReaderInfo::from_configuration(&b).is_err());
    assert!(ReaderInfo::from_tpdu_configuration(&blob()).is_err());
}

#[test]
fn a_tpdu_reader_leaves_61xx_and_6cxx_to_the_host() {
    assert_eq!(info().capabilities(), Capabilities::EXTENDED_APDU);
    run(vec![], Params::DEFAULT, |t1| {
        assert!(!t1.capabilities().reader_resolves);
    });
}

#[test]
fn the_plain_reader_refuses_to_send_an_apdu_to_a_tpdu_reader() {
    let mut scratch = [0u8; 271];
    let mut reader = Reader::new(Script::new(vec![]), info(), &mut scratch);
    let mut response = [0u8; 16];
    assert_eq!(
        reader.transmit(&SELECT, &mut response),
        Err(Error::TpduLevel)
    );
    assert_eq!(reader.submit(0, &SELECT), Err(Error::TpduLevel));
}

#[test]
fn the_t1_reader_is_built_only_on_a_tpdu_reader_that_has_t1() {
    let mut scratch = [0u8; 271];
    let apdu = ReaderInfo::from_configuration(&blob()).unwrap();
    let reader = Reader::new(Script::new(vec![]), apdu, &mut scratch);
    assert!(matches!(
        T1Reader::new(reader, Params::DEFAULT),
        Err(SetupError::NotTpduLevel)
    ));

    let mut t0_only = info();
    t0_only.protocols = ReaderInfo::from_tpdu_configuration(&t0_blob())
        .unwrap()
        .protocols;
    let reader = Reader::new(Script::new(vec![]), t0_only, &mut scratch);
    assert!(matches!(
        T1Reader::new(reader, Params::DEFAULT),
        Err(SetupError::T1NotSupported)
    ));
}

/// The TPDU blob with `dwProtocols` 1 (T=0 only).
fn t0_blob() -> Vec<u8> {
    let mut d = common::ccid_short_apdu();
    d[6] = 0x01;
    d[common::OFF_FEATURES..common::OFF_FEATURES + 4].copy_from_slice(&TPDU.to_le_bytes());
    common::blob_with_class(&d)
}

#[test]
fn one_apdu_is_one_i_block_each_way_after_the_ifs_request() {
    let [a, b] = ifs(0);
    run(
        vec![
            a,
            b,
            out(1, 0, &block(0x00, &SELECT)),
            card(1, &block(0x00, &[0x90, 0x00])),
            // the second command: no second IFS request, N(S) 1
            out(2, 0, &block(0x40, &SELECT)),
            card(2, &block(0x40, &[0x6A, 0x82])),
        ],
        Params::DEFAULT,
        |t1| {
            assert_eq!(send(t1, &SELECT), Ok(vec![0x90, 0x00]));
            assert_eq!(send(t1, &SELECT), Ok(vec![0x6A, 0x82]));
        },
    );
}

#[test]
fn a_command_and_a_response_are_chained_in_blocks() {
    let [a, b] = ifs(0);
    run(
        vec![
            a,
            b,
            out(1, 0, &block(0x20, &SELECT[..4])),
            card(1, &block(0x90, &[])),
            out(2, 0, &block(0x40, &SELECT[4..])),
            card(2, &block(0x20, &[1, 2])),
            out(3, 0, &block(0x90, &[])),
            card(3, &block(0x40, &[0x90, 0x00])),
        ],
        Params {
            ifsc: 4,
            ..Params::DEFAULT
        },
        |t1| assert_eq!(send(t1, &SELECT), Ok(vec![1, 2, 0x90, 0x00])),
    );
}

#[test]
fn a_waiting_time_extension_is_answered_and_passed_to_the_reader_in_bbwi() {
    let [a, b] = ifs(0);
    run(
        vec![
            a,
            b,
            out(1, 0, &block(0x00, &SELECT)),
            card(1, &block(0xC3, &[0x02])),
            out(2, 2, &block(0xE3, &[0x02])),
            card(2, &block(0x00, &[0x90, 0x00])),
        ],
        Params::DEFAULT,
        |t1| assert_eq!(send(t1, &SELECT), Ok(vec![0x90, 0x00])),
    );
}

#[test]
fn a_card_that_asks_for_time_for_ever_is_bounded() {
    let [a, b] = ifs(0);
    let mut scratch = [0u8; 271];
    let reader = Reader::new(
        script([
            a,
            b,
            out(1, 0, &block(0x00, &SELECT)),
            card(1, &block(0xC3, &[0x02])),
            out(2, 2, &block(0xE3, &[0x02])),
            card(2, &block(0xC3, &[0x02])),
        ]),
        info(),
        &mut scratch,
    );
    let mut reader = reader;
    reader.set_max_time_extensions(1);
    let mut t1 = T1Reader::new(reader, Params::DEFAULT).unwrap();
    assert_eq!(
        send(&mut t1, &SELECT),
        Err(Error::TimeExtensionLimit { limit: 1 })
    );
    t1.into_reader().into_usb().finish();
}

#[test]
fn an_empty_chained_block_is_refused() {
    let [a, b] = ifs(0);
    run(
        vec![
            a,
            b,
            out(1, 0, &block(0x00, &SELECT)),
            card(1, &block(0x20, &[])),
        ],
        Params::DEFAULT,
        |t1| assert_eq!(send(t1, &SELECT), Err(Error::EmptyChainBlock)),
    );
}

#[test]
fn a_mute_card_and_a_parity_error_are_recovered_with_r_blocks() {
    // ICC_MUTE is FEh, XFR_PARITY_ERROR is FDh, bStatus 40h is failed with an active card
    for (error, r) in [(0xFE, 0x82), (0xFD, 0x81)] {
        let [a, b] = ifs(0);
        run(
            vec![
                a,
                b,
                out(1, 0, &block(0x00, &SELECT)),
                failed(1, 0x40, error),
                out(2, 0, &block(r, &[])),
                card(2, &block(0x00, &[0x90, 0x00])),
            ],
            Params::DEFAULT,
            |t1| assert_eq!(send(t1, &SELECT), Ok(vec![0x90, 0x00])),
        );
    }
}

#[test]
fn a_mute_answer_with_no_card_present_is_the_readers_failure() {
    let [a, b] = ifs(0);
    run(
        vec![
            a,
            b,
            out(1, 0, &block(0x00, &SELECT)),
            failed(1, 0x42, 0xFE),
        ],
        Params::DEFAULT,
        |t1| {
            assert!(matches!(
                send(t1, &SELECT),
                Err(Error::CommandFailed { .. })
            ));
        },
    );
}

#[test]
fn after_a_failed_exchange_the_next_one_resynchronises_first() {
    let [a, b] = ifs(0);
    let [c, d] = ifs(3);
    run(
        vec![
            a,
            b,
            out(1, 0, &block(0x00, &SELECT)),
            Step::InFail(MockError(7)),
            out(2, 0, &block(0xC0, &[])),
            card(2, &block(0xE0, &[])),
            c,
            d,
            out(4, 0, &block(0x00, &SELECT)),
            card(4, &block(0x00, &[0x90, 0x00])),
        ],
        Params::DEFAULT,
        |t1| {
            assert_eq!(send(t1, &SELECT), Err(Error::Transport(MockError(7))));
            assert_eq!(send(t1, &SELECT), Ok(vec![0x90, 0x00]));
        },
    );
}

#[test]
fn three_failures_at_the_start_ask_for_a_warm_reset_and_nothing_more_is_sent() {
    let request = block(0xC1, &[0xFE]);
    run(
        vec![
            out(0, 0, &request),
            failed(0, 0x40, 0xFE),
            out(1, 0, &request),
            failed(1, 0x40, 0xFE),
            out(2, 0, &request),
            failed(2, 0x40, 0xFE),
        ],
        Params::DEFAULT,
        |t1| {
            assert_eq!(send(t1, &SELECT), Err(Error::WarmResetRequired));
            assert_eq!(send(t1, &SELECT), Err(Error::WarmResetRequired));
        },
    );
}

#[test]
fn a_response_that_does_not_fit_is_reported_with_its_size() {
    let [a, b] = ifs(0);
    run(
        vec![
            a,
            b,
            out(1, 0, &block(0x00, &SELECT)),
            card(1, &block(0x00, &[1, 2, 0x90, 0x00])),
        ],
        Params::DEFAULT,
        |t1| {
            let mut response = [0u8; 2];
            assert_eq!(
                t1.transmit(&SELECT, &mut response),
                Err(Error::ResponseTooLarge {
                    needed: 4,
                    capacity: 2
                })
            );
        },
    );
}

#[test]
fn an_empty_command_is_refused_unsent() {
    run(vec![], Params::DEFAULT, |t1| {
        assert_eq!(send(t1, &[]), Err(Error::T1(T1Error::EmptyCommand)));
    });
}

#[test]
fn ifsc_and_ifsd_are_limited_to_what_one_message_holds() {
    // dwMaxCCIDMessageLength 64: 54 bytes of block, 50 of information with an LRC (32h)
    let info = ReaderInfo::from_tpdu_configuration(&blob_features_max(TPDU, 64)).unwrap();
    let command = [0x11u8; 60];
    let mut scratch = [0u8; 271];
    let reader = Reader::new(
        script([
            out(0, 0, &block(0xC1, &[0x32])),
            card(0, &block(0xE1, &[0x32])),
            out(1, 0, &block(0x20, &command[..50])),
            card(1, &block(0x90, &[])),
            out(2, 0, &block(0x40, &command[50..])),
            card(2, &block(0x00, &[0x90, 0x00])),
        ]),
        info,
        &mut scratch,
    );
    let params = Params {
        ifsc: 254,
        ..Params::DEFAULT
    };
    let mut t1 = T1Reader::new(reader, params).unwrap();
    assert_eq!(send(&mut t1, &command), Ok(vec![0x90, 0x00]));
    t1.into_reader().into_usb().finish();
}

#[test]
fn a_crc_card_gets_two_epilogue_bytes_of_room() {
    let info = ReaderInfo::from_tpdu_configuration(&blob_features_max(TPDU, 64)).unwrap();
    let mut scratch = [0u8; 271];
    let params = Params {
        edc: Edc::Crc,
        ..Params::DEFAULT
    };
    // the offer is what matters here: the script fails the first send
    let usb = Script::new(vec![Step::OutFail(MockError(1))]);
    let reader = Reader::new(usb, info, &mut scratch);
    let mut t1 = T1Reader::new(reader, params).unwrap();
    assert_eq!(t1.ifsd_offer(), 49);
    assert_eq!(send(&mut t1, &SELECT), Err(Error::Transport(MockError(1))));
}

#[test]
fn exchange_follows_61xx_because_the_reader_does_not() {
    let [a, b] = ifs(0);
    run(
        vec![
            a,
            b,
            out(1, 0, &block(0x00, &[0x00, 0xCB, 0x3F, 0xFF, 0x00])),
            card(1, &block(0x00, &[0x61, 0x02])),
            out(2, 0, &block(0x40, &[0x00, 0xC0, 0x00, 0x00, 0x02])),
            card(2, &block(0x40, &[7, 8, 0x90, 0x00])),
        ],
        Params::DEFAULT,
        |t1| {
            let (mut tx, mut rx, mut data) = ([0u8; 300], [0u8; 300], [0u8; 16]);
            let command = Command::new(0x00, 0xCB, 0x3F, 0xFF).with_le(256);
            let reply = exchange(
                t1,
                &command,
                &Policy::DEFAULT,
                Buffers {
                    command: &mut tx,
                    response: &mut rx,
                },
                &mut data,
            )
            .unwrap();
            assert_eq!(reply.data, [7, 8]);
        },
    );
}

#[test]
fn a_resynchronisation_in_mid_command_is_reported_and_the_ifs_request_is_repeated() {
    let [a, b] = ifs(0);
    let [c, d] = ifs(5);
    let mut bad = block(0x00, &[0x90, 0x00]);
    *bad.last_mut().unwrap() ^= 0xFF;
    run(
        vec![
            a,
            b,
            out(1, 0, &block(0x00, &SELECT)),
            card(1, &bad),
            out(2, 0, &block(0x81, &[])),
            card(2, &bad),
            out(3, 0, &block(0x81, &[])),
            card(3, &bad),
            out(4, 0, &block(0xC0, &[])),
            card(4, &block(0xE0, &[])),
            c,
            d,
            out(6, 0, &block(0x00, &SELECT)),
            card(6, &block(0x00, &[0x90, 0x00])),
        ],
        Params::DEFAULT,
        |t1| {
            assert_eq!(send(t1, &SELECT), Err(Error::T1(T1Error::Resynchronised)));
            assert_eq!(send(t1, &SELECT), Ok(vec![0x90, 0x00]));
        },
    );
}

#[test]
fn a_scratch_buffer_too_small_for_a_block_and_a_reserved_ifsc_are_refused() {
    // 40 bytes of scratch hold 30 bytes of block: 26 of information, less than the initial 32
    let mut small = [0u8; 40];
    let reader = Reader::new(Script::new(vec![]), info(), &mut small);
    assert!(matches!(
        T1Reader::new(reader, Params::DEFAULT),
        Err(SetupError::BlockTooSmall { room: 30 })
    ));

    let mut scratch = [0u8; 271];
    let reader = Reader::new(Script::new(vec![]), info(), &mut scratch);
    let params = Params {
        ifsc: 0,
        ..Params::DEFAULT
    };
    assert!(matches!(
        T1Reader::new(reader, params),
        Err(SetupError::T1(T1Error::InvalidIfs(0)))
    ));
}

#[test]
fn the_ifsd_offer_is_limited_by_dwmaxifsd_and_zero_keeps_the_initial_value() {
    for (max_ifsd, offer) in [(40u32, 40u8), (0, 32), (1000, 254)] {
        let mut info = info();
        info.max_ifsd = max_ifsd;
        let mut scratch = [0u8; 271];
        let reader = Reader::new(Script::new(vec![]), info, &mut scratch);
        let t1 = T1Reader::new(reader, Params::DEFAULT).unwrap();
        assert_eq!(t1.ifsd_offer(), offer, "dwMaxIFSD {max_ifsd}");
    }
}

/// The IFS exchange, SELECT, and the replies of a card that then keeps sending `request`.
fn flood(request: (u8, &[u8]), answer: (u8, &[u8])) -> Vec<Step> {
    let [a, b] = ifs(0);
    vec![
        a,
        b,
        out(1, 0, &block(0x00, &SELECT)),
        card(1, &block(request.0, request.1)),
        out(2, 0, &block(answer.0, answer.1)),
        card(2, &block(request.0, request.1)),
    ]
}

#[test]
fn a_card_that_asks_for_an_abortion_or_an_ifs_for_ever_is_bounded() {
    let abort: (u8, &[u8], u8) = (0xC2, &[], 0xE2);
    let ifs_request: (u8, &[u8], u8) = (0xC1, &[0xFE], 0xE1);
    for (pcb, inf, answer) in [abort, ifs_request] {
        let mut scratch = [0u8; 271];
        let mut reader = Reader::new(
            Script::new(flood((pcb, inf), (answer, inf))),
            info(),
            &mut scratch,
        );
        reader.set_max_time_extensions(1);
        let mut t1 = T1Reader::new(reader, Params::DEFAULT).unwrap();
        assert_eq!(
            send(&mut t1, &SELECT),
            Err(Error::TimeExtensionLimit { limit: 1 })
        );
        t1.into_reader().into_usb().finish();
    }
}

#[test]
fn a_chain_without_end_after_an_abortion_is_bounded() {
    let [a, b] = ifs(0);
    let inf = [0x01; 254];
    let mut steps = vec![
        a,
        b,
        out(1, 0, &block(0x00, &SELECT)),
        card(1, &block(0x20, &inf)),
        out(2, 0, &block(0x90, &[])),
        card(2, &block(0xC2, &[])),
        out(3, 0, &block(0xE2, &[])),
    ];
    // 259 blocks of 254 bytes pass 65 538; the last one is not acknowledged
    let mut seq = 3u8;
    for i in 1..259u32 {
        let odd = i % 2 == 1;
        steps.push(card(seq, &block(if odd { 0x60 } else { 0x20 }, &inf)));
        if i < 258 {
            seq = seq.wrapping_add(1);
            steps.push(out(seq, 0, &block(if odd { 0x80 } else { 0x90 }, &[])));
        }
    }
    run(steps, Params::DEFAULT, |t1| {
        assert_eq!(
            send(t1, &SELECT),
            Err(Error::ResponseTooLarge {
                needed: 259 * 254,
                capacity: 65_538
            })
        );
    });
}

#[test]
fn an_abortion_by_the_card_needs_no_resynchronisation() {
    // ISO/IEC 7816-3:2006 Annex A scenario 26, then the next command.
    let [a, b] = ifs(0);
    run(
        vec![
            a,
            b,
            out(1, 0, &block(0x00, &SELECT)),
            card(1, &block(0x20, &[0x09])),
            out(2, 0, &block(0x90, &[])),
            card(2, &block(0xC2, &[])),
            out(3, 0, &block(0xE2, &[])),
            card(3, &block(0x40, &[0x6F, 0x00])),
            out(4, 0, &block(0x40, &SELECT)),
            card(4, &block(0x00, &[0x90, 0x00])),
        ],
        Params::DEFAULT,
        |t1| {
            assert_eq!(send(t1, &SELECT), Err(Error::T1(T1Error::Aborted)));
            assert_eq!(send(t1, &SELECT), Ok(vec![0x90, 0x00]));
        },
    );
}
