//! Authentication of the PIV Card Application Administrator with key `9B`, SP 800-73-5 Part 2 Appendix A.1 and
//! A.2. The commands have the layout of Tables 22 and 23; the values are CONSTRUCTED by the test backend of
//! `common/admin.rs`, which is not cryptography.

mod common;

use apdu_core::{Command, StatusWord};
use common::admin::*;
use common::{CHUID_TAG_LIST, Card, get_data, select, send};
use piv_applet::{KeyError, MAX_RESPONSE_LEN, PivApplet};
use piv_model::{AlgorithmId, PIV_AID};

const OK: StatusWord = StatusWord::SUCCESS;
const NOT_SATISFIED: StatusWord = StatusWord(0x6982);
const BAD_DATA: StatusWord = StatusWord(0x6A80);
const BAD_P1_P2: StatusWord = StatusWord(0x6A86);

/// One APDU straight into the applet.
fn raw(c: &mut AdminCard, command: &[u8]) -> Vec<u8> {
    let mut out = [0; MAX_RESPONSE_LEN];
    let n = c.applet.process(command, &mut out).unwrap();
    out[..n].to_vec()
}

/// A right answer to `drawn`, AES-128.
fn right(drawn: &[u8]) -> Vec<u8> {
    encrypt(AES128, drawn)
}

#[test]
fn a_challenge_answered_right_authenticates_the_administrator() {
    for (algorithm, n) in [
        (AlgorithmId::Aes128Ecb, 16),
        (AlgorithmId::Aes192Ecb, 16),
        (AlgorithmId::Aes256Ecb, 16),
        (AlgorithmId::TripleDesEcb00, 8),
        (AlgorithmId::TripleDesEcb03, 8),
    ] {
        let mut c = card();
        assert!(!c.applet.is_admin_authenticated());
        let drawn = challenge(&mut c, algorithm);
        assert_eq!(drawn.len(), n, "{algorithm:?}");
        assert!(!c.applet.is_admin_authenticated());
        assert_eq!(respond(&mut c, algorithm, &encrypt(algorithm, &drawn)), OK);
        assert!(c.applet.is_admin_authenticated());
        // It is the administrator's status, not the cardholder's.
        assert!(!c.applet.is_pin_verified());
        assert_eq!(
            (c.applet.backend().decrypted, c.applet.backend().encrypted),
            (1, 0)
        );
    }
}

#[test]
fn the_request_is_the_bytes_of_table_22() {
    let mut c = card();
    let answer = raw(
        &mut c,
        &[0x00, 0x87, 0x08, 0x9B, 0x04, 0x7C, 0x02, 0x81, 0x00, 0x00],
    );
    assert_eq!(answer[..4], [0x7C, 0x12, 0x81, 0x10]);
    assert_eq!(answer[20..], [0x90, 0x00]);
}

#[test]
fn a_witness_and_a_challenge_authenticate_both_sides() {
    let mut c = card();
    let hidden = witness(&mut c, AES128);
    let clear = decrypt(AES128, &hidden);
    assert_ne!(clear, hidden);
    let own = [0xC3; 16];
    let (answer, sw) = ga(&mut c, 0x08, &mutual(&clear, &own));
    assert_eq!(sw, OK);
    assert_eq!(only(&answer, 0x82), encrypt(AES128, &own));
    assert!(c.applet.is_admin_authenticated());
}

#[test]
fn a_wrong_witness_gets_nothing_encrypted() {
    for wrong_at in [0, 15] {
        let mut c = card();
        let mut clear = decrypt(AES128, &witness(&mut c, AES128));
        clear[wrong_at] ^= 1;
        let (data, sw) = ga(&mut c, 0x08, &mutual(&clear, &[0xC3; 16]));
        assert_eq!((data, sw), (vec![], NOT_SATISFIED));
        assert!(!c.applet.is_admin_authenticated());
        // The one encryption is that of the witness.
        assert_eq!(c.applet.backend().encrypted, 1);
    }
}

#[test]
fn a_replayed_response_is_refused_and_ends_the_status() {
    let mut c = card();
    let drawn = challenge(&mut c, AES128);
    assert_eq!(respond(&mut c, AES128, &right(&drawn)), OK);
    // The same bytes again, with nothing outstanding.
    assert_eq!(respond(&mut c, AES128, &right(&drawn)), NOT_SATISFIED);
    assert!(!c.applet.is_admin_authenticated());
    // And against a new challenge.
    let next = challenge(&mut c, AES128);
    assert_ne!(next, drawn);
    assert_eq!(respond(&mut c, AES128, &right(&drawn)), NOT_SATISFIED);
    assert!(!c.applet.is_admin_authenticated());
}

#[test]
fn a_replayed_mutual_command_is_refused() {
    let mut c = card();
    let clear = decrypt(AES128, &witness(&mut c, AES128));
    let objects = mutual(&clear, &[0xC3; 16]);
    assert_eq!(ga(&mut c, 0x08, &objects).1, OK);
    assert_eq!(ga(&mut c, 0x08, &objects), (vec![], NOT_SATISFIED));
    assert!(!c.applet.is_admin_authenticated());
    witness(&mut c, AES128);
    assert_eq!(ga(&mut c, 0x08, &objects), (vec![], NOT_SATISFIED));
}

#[test]
fn a_challenge_is_used_once_whatever_the_answer() {
    let mut c = card();
    let drawn = challenge(&mut c, AES128);
    let mut wrong = right(&drawn);
    wrong[15] ^= 0x80;
    assert_eq!(respond(&mut c, AES128, &wrong), NOT_SATISFIED);
    assert_eq!(respond(&mut c, AES128, &right(&drawn)), NOT_SATISFIED);
    // A badly formed answer uses it too.
    let drawn = challenge(&mut c, AES128);
    assert_eq!(respond(&mut c, AES128, &right(&drawn)[..15]), BAD_DATA);
    assert_eq!(respond(&mut c, AES128, &right(&drawn)), NOT_SATISFIED);
    assert!(!c.applet.is_admin_authenticated());
}

/// Were the two protocols not told apart, the encrypted witness sent back unchanged would pass as the
/// encryption of the value the card remembers: authentication without the key.
#[test]
fn an_answer_of_one_protocol_is_not_taken_by_the_other() {
    let mut c = card();
    let hidden = witness(&mut c, AES128);
    assert_eq!(respond(&mut c, AES128, &hidden), NOT_SATISFIED);
    assert!(!c.applet.is_admin_authenticated());
    // A clear challenge sent back as a witness is as free.
    let drawn = challenge(&mut c, AES128);
    assert_eq!(
        ga(&mut c, 0x08, &mutual(&drawn, &[0; 16])),
        (vec![], NOT_SATISFIED)
    );
    assert!(!c.applet.is_admin_authenticated());
    assert_eq!(c.applet.backend().decrypted, 0);
    assert_eq!(c.applet.backend().encrypted, 1);
}

#[test]
fn an_answer_names_the_algorithm_of_the_request() {
    let mut c = card();
    let drawn = challenge(&mut c, AES128);
    let other = AlgorithmId::Aes256Ecb;
    assert_eq!(
        respond(&mut c, other, &encrypt(other, &drawn)),
        NOT_SATISFIED
    );
    assert!(!c.applet.is_admin_authenticated());
    assert_eq!(c.applet.backend().decrypted, 0);
}

#[test]
fn any_command_but_get_response_discards_the_challenge() {
    let others: [&[u8]; 5] = [
        &[0x00, 0x20, 0x00, 0x80],
        &[
            0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x02, 0x00,
        ],
        &[
            0x00, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0, 0x00,
        ],
        &[0x00, 0x70, 0x00, 0x00, 0x01],
        &[0x00],
    ];
    for other in others {
        let mut c = card();
        let drawn = challenge(&mut c, AES128);
        raw(&mut c, other);
        assert_eq!(
            respond(&mut c, AES128, &right(&drawn)),
            NOT_SATISFIED,
            "{other:02X?}"
        );
    }
}

#[test]
fn get_response_keeps_the_challenge() {
    let mut c = card();
    let first = raw(
        &mut c,
        &[0x00, 0x87, 0x08, 0x9B, 0x04, 0x7C, 0x02, 0x81, 0x00, 0x04],
    );
    assert_eq!(first[4..], [0x61, 16]);
    let rest = raw(&mut c, &[0x00, 0xC0, 0x00, 0x00, 0x00]);
    let mut drawn = first[..4].to_vec();
    drawn.extend_from_slice(&rest[..16]);
    assert_eq!(respond(&mut c, AES128, &right(&drawn[4..])), OK);
}

#[test]
fn a_new_request_ends_the_status_until_it_is_answered() {
    for request in [[0x81, 0x00], [0x80, 0x00]] {
        let mut c = card();
        authenticate(&mut c);
        assert_eq!(ga(&mut c, 0x08, &request).1, OK);
        assert!(!c.applet.is_admin_authenticated(), "{request:02X?}");
    }
}

#[test]
fn a_failed_authentication_ends_the_status() {
    let bad: [(u8, &[u8], StatusWord); 8] = [
        // an asymmetric algorithm, a suite, no algorithm
        (0x11, &[0x81, 0x00], BAD_P1_P2),
        (0x27, &[0x81, 0x00], BAD_P1_P2),
        (0x99, &[0x81, 0x00], BAD_P1_P2),
        // both requests at once, a request with a response slot, an exponentiation, nothing
        (0x08, &[0x80, 0x00, 0x81, 0x00], BAD_DATA),
        (0x08, &[0x81, 0x00, 0x82, 0x00], BAD_DATA),
        (0x08, &[0x85, 0x00], BAD_DATA),
        (0x08, &[], BAD_DATA),
        // an answer of another length
        (0x08, &[0x82, 0x01, 0x00], BAD_DATA),
    ];
    for (algorithm, objects, sw) in bad {
        let mut c = card();
        authenticate(&mut c);
        assert_eq!(
            ga(&mut c, algorithm, objects),
            (vec![], sw),
            "{objects:02X?}"
        );
        assert!(!c.applet.is_admin_authenticated());
    }
}

/// The objects of a second command, built from the clear witness.
type Form = fn(&[u8]) -> Vec<u8>;

#[test]
fn a_mutual_answer_has_a_witness_and_a_challenge_of_one_block() {
    let filled_slot = |w: &[u8]| {
        let mut o = tlv(0x80, w);
        o.extend(tlv(0x81, &[1; 16]));
        o.extend(tlv(0x82, &[0]));
        o
    };
    let forms: [Form; 4] = [
        |w| mutual(w, &[1; 15]),
        |w| mutual(w, &[1; 32]),
        |w| mutual(&w[..15], &[1; 16]),
        filled_slot,
    ];
    for form in forms {
        let mut c = card();
        let clear = decrypt(AES128, &witness(&mut c, AES128));
        assert_eq!(ga(&mut c, 0x08, &form(&clear)), (vec![], BAD_DATA));
    }
}

/// Constructed: the second command as clients send it, with `80` and `81` only.
#[test]
fn a_mutual_answer_may_leave_out_the_empty_82() {
    let mut c = card();
    let mut objects = tlv(0x80, &decrypt(AES128, &witness(&mut c, AES128)));
    objects.extend(tlv(0x81, &[1; 16]));
    let (answer, sw) = ga(&mut c, 0x08, &objects);
    assert_eq!(sw, OK);
    assert_eq!(answer, tlv(0x7C, &tlv(0x82, &encrypt(AES128, &[1; 16]))));
    assert!(c.applet.is_admin_authenticated());
}

#[test]
fn a_reset_clears_the_status() {
    let mut c = card();
    authenticate(&mut c);
    c.applet.reset();
    assert!(!c.applet.is_admin_authenticated());
    send(&mut c, &select(&PIV_AID));
    assert!(!c.applet.is_admin_authenticated());
    // That it discards a challenge too is in `keys/tests.rs`: the SELECT needed here would do that anyway.
}

#[test]
fn selecting_piv_again_keeps_the_status() {
    let mut c = card();
    authenticate(&mut c);
    send(&mut c, &select(&PIV_AID));
    assert!(c.applet.is_admin_authenticated());
}

#[test]
fn each_channel_has_its_own_status_and_challenge() {
    let mut c = card();
    // Open channel 1 by selecting PIV on it.
    let mut pick = vec![0x01, 0xA4, 0x04, 0x00, 0x0B];
    pick.extend_from_slice(&PIV_AID);
    pick.push(0x00);
    let answer = raw(&mut c, &pick);
    assert_eq!(answer[answer.len() - 2..], [0x90, 0x00]);
    authenticate(&mut c);
    assert!(!c.applet.is_admin_authenticated_on(1));

    // A challenge of channel 0 is not answered on channel 1, and is gone.
    let drawn = challenge(&mut c, AES128);
    let mut answer = vec![0x01, 0x87, 0x08, 0x9B, 20, 0x7C, 18, 0x82, 16];
    answer.extend(right(&drawn));
    assert_eq!(raw(&mut c, &answer), [0x69, 0x82]);
    assert!(!c.applet.is_admin_authenticated_on(1));
    assert_eq!(respond(&mut c, AES128, &right(&drawn)), NOT_SATISFIED);
}

/// One link of GENERAL AUTHENTICATE with algorithm `08`.
fn link(cla: u8, p2: u8, piece: &[u8]) -> Vec<u8> {
    let mut a = vec![cla, 0x87, 0x08, p2, low(piece.len())];
    a.extend_from_slice(piece);
    a
}

#[test]
fn the_answer_may_come_chained() {
    let mut c = card();
    let drawn = challenge(&mut c, AES128);
    let data = tlv(0x7C, &tlv(0x82, &right(&drawn)));
    assert_eq!(raw(&mut c, &link(0x10, 0x9B, &data[..7])), [0x90, 0x00]);
    assert_eq!(raw(&mut c, &link(0x00, 0x9B, &data[7..])), [0x90, 0x00]);
    assert!(c.applet.is_admin_authenticated());
}

#[test]
fn an_interrupted_chain_leaves_no_challenge_to_answer() {
    let mut c = card();
    let drawn = challenge(&mut c, AES128);
    let data = tlv(0x7C, &tlv(0x82, &right(&drawn)));
    raw(&mut c, &link(0x10, 0x9B, &data[..7]));
    send(&mut c, &get_data(&CHUID_TAG_LIST));
    assert_eq!(raw(&mut c, &link(0x00, 0x9B, &data)), [0x69, 0x82]);
}

#[test]
fn a_link_for_another_key_is_another_command() {
    let mut c = card();
    let drawn = challenge(&mut c, AES128);
    let data = tlv(0x7C, &tlv(0x82, &right(&drawn)));
    assert_eq!(raw(&mut c, &link(0x10, 0x9A, &[0x7C])), [0x90, 0x00]);
    // The mismatched link ends that chain; the challenge went with the link.
    assert_eq!(raw(&mut c, &link(0x00, 0x9B, &data)), [0x6A, 0x86]);
    assert_eq!(raw(&mut c, &link(0x00, 0x9B, &data)), [0x69, 0x82]);
}

#[test]
fn a_backend_that_cannot_do_it_authenticates_nobody() {
    let mut none = Card {
        applet: PivApplet::new(),
        sent: Vec::new(),
    };
    send(&mut none, &select(&PIV_AID));
    for request in [[0x7C, 0x02, 0x81, 0x00], [0x7C, 0x02, 0x80, 0x00]] {
        let cmd = Command::new(0x00, 0x87, 0x08, 0x9B)
            .with_data(&request)
            .with_le(256);
        assert_eq!(send(&mut none, &cmd).1, StatusWord(0x6A81));
    }

    // Random bytes fail: nothing is outstanding.
    let mut c = card();
    c.applet = PivApplet::new()
        .with_backend(Admin {
            fail_random: Some(KeyError::Failed),
            ..Admin::default()
        })
        .with_store(Store::new(64));
    send(&mut c, &select(&PIV_AID));
    assert_eq!(
        ga(&mut c, 0x08, &[0x81, 0x00]),
        (vec![], StatusWord(0x6F00))
    );
    assert_eq!(respond(&mut c, AES128, &[0; 16]), NOT_SATISFIED);
}

/// A card whose backend is `backend`, selected.
fn with(backend: Admin) -> AdminCard {
    let mut c = Card {
        applet: PivApplet::new()
            .with_backend(backend)
            .with_store(Store::new(64)),
        sent: Vec::new(),
    };
    send(&mut c, &select(&PIV_AID));
    c
}

#[test]
fn a_cipher_error_authenticates_nobody() {
    for (fail, short, sw) in [
        (Some(KeyError::NoKey), false, 0x6A86),
        (Some(KeyError::Unsupported), false, 0x6A81),
        (None, true, 0x6F00),
    ] {
        // A.1: the decryption fails. The answer is the right one.
        let mut c = with(Admin {
            fail_cipher: fail,
            short,
            ..Admin::default()
        });
        let drawn = challenge(&mut c, AES128);
        assert_eq!(respond(&mut c, AES128, &right(&drawn)), StatusWord(sw));
        assert!(!c.applet.is_admin_authenticated());
        // A.2: the encryption of the witness fails.
        assert_eq!(ga(&mut c, 0x08, &[0x80, 0x00]), (vec![], StatusWord(sw)));
    }
}

#[test]
fn a_key_of_another_algorithm_is_refused() {
    let mut c = with(Admin {
        holds: Some(AlgorithmId::Aes256Ecb),
        ..Admin::default()
    });
    let drawn = challenge(&mut c, AES128);
    assert_eq!(respond(&mut c, AES128, &right(&drawn)), BAD_P1_P2);
    assert!(!c.applet.is_admin_authenticated());
}

#[test]
fn a_buffer_too_small_changes_nothing() {
    let mut c = card();
    let request = [0x00, 0x87, 0x08, 0x9B, 0x04, 0x7C, 0x02, 0x81, 0x00, 0x00];
    let drawn = challenge(&mut c, AES128);
    // The request does not draw, so the challenge outstanding stays the same.
    let mut out = [0; 1];
    assert!(c.applet.process(&request, &mut out).is_err());
    assert_eq!(c.applet.backend().draws, 1);
    // Nor does an answer whose status word does not fit count.
    let mut answer = vec![0x00, 0x87, 0x08, 0x9B, 20, 0x7C, 18, 0x82, 16];
    answer.extend(right(&drawn));
    assert!(c.applet.process(&answer, &mut out).is_err());
    assert!(!c.applet.is_admin_authenticated());
    assert_eq!(respond(&mut c, AES128, &right(&drawn)), OK);
}

/// A run begun as a chain and never finished, or too long to be taken, is an aborted one.
#[test]
fn an_aborted_chain_of_9b_ends_the_status() {
    let mut c = card();
    authenticate(&mut c);
    assert_eq!(raw(&mut c, &link(0x10, 0x9B, &[0x7C])), [0x90, 0x00]);
    assert!(!c.applet.is_admin_authenticated());
    send(&mut c, &get_data(&CHUID_TAG_LIST));
    assert!(!c.applet.is_admin_authenticated());

    // More than the chain buffer takes, in one extended-length link.
    authenticate(&mut c);
    let mut long = vec![0x10, 0x87, 0x08, 0x9B, 0x00, 0x02, 0x01];
    long.extend([0; 513]);
    assert_eq!(raw(&mut c, &long), [0x6A, 0x80]);
    assert!(!c.applet.is_admin_authenticated());
}

/// The witness is the secret of Appendix A.2: it must not be what is left in the answer when a backend says it
/// encrypted and did not.
#[test]
fn a_backend_that_writes_nothing_does_not_give_the_witness_away() {
    let mut c = card();
    c.applet = PivApplet::new()
        .with_backend(Admin {
            silent: true,
            ..Admin::default()
        })
        .with_store(Store::new(64));
    assert_eq!(send(&mut c, &select(&PIV_AID)).1, OK);
    assert_eq!(witness(&mut c, AES128), [0; 16]);
}

/// SP 800-73-5 Part 2 §2.4.2: an aborted or failed execution sets the status FALSE, also one refused for its
/// class byte (secure messaging is not built, and the other classes are not allowed).
#[test]
fn a_request_refused_for_its_class_byte_ends_the_status() {
    for cla in [0x04, 0x08, 0x0C, 0x1C, 0x80] {
        let mut c = card();
        authenticate(&mut c);
        let answer = raw(
            &mut c,
            &[cla, 0x87, 0x08, 0x9B, 0x04, 0x7C, 0x02, 0x81, 0x00],
        );
        assert_ne!(answer[answer.len() - 2..], [0x90, 0x00], "{cla:02X}");
        assert!(!c.applet.is_admin_authenticated(), "{cla:02X}");
    }
}

#[test]
fn get_response_on_another_channel_keeps_the_challenge() {
    let mut c = card();
    assert_eq!(
        raw(&mut c, &[0x00, 0x70, 0x00, 0x00, 0x01]),
        [0x01, 0x90, 0x00]
    );
    let drawn = challenge(&mut c, AES128);
    assert_eq!(raw(&mut c, &[0x01, 0xC0, 0x00, 0x00, 0x00]), [0x69, 0x85]);
    assert_eq!(respond(&mut c, AES128, &right(&drawn)), OK);
}

/// The Lc bytes SP 800-73-5 Part 2 Appendix A.1 and A.2 print for the second command (`0C`, `18`) are shorter
/// than the data they head. Such a command matches no case and is `67 00`. The bytes are CONSTRUCTED.
#[test]
fn a_command_with_the_lc_of_tables_22_and_23_is_6700() {
    let mut c = card();
    for (lc, objects) in [
        (0x0C_u8, tlv(0x82, &[0; 16])),
        (0x18, mutual(&[0; 16], &[0; 16])),
    ] {
        let data = tlv(0x7C, &objects);
        assert!(data.len() > usize::from(lc) + 1);
        let mut command = vec![0x00, 0x87, 0x08, 0x9B, lc];
        command.extend(data);
        command.push(0x00);
        assert_eq!(raw(&mut c, &command), [0x67, 0x00]);
    }
}

/// No text read states a retry counter for `9B`.
#[test]
fn wrong_answers_never_lock_the_administration_key() {
    let mut c = card();
    for _ in 0..100 {
        let drawn = challenge(&mut c, AES128);
        assert_eq!(respond(&mut c, AES128, &drawn), NOT_SATISFIED);
    }
    authenticate(&mut c);
}

/// The applet keeps no record of earlier challenges: a backend that repeats its bytes is believed, and the
/// same answer passes again.
#[test]
fn a_repeated_challenge_is_not_noticed() {
    let mut c = stuck_card();
    let first = challenge(&mut c, AES128);
    assert_eq!(respond(&mut c, AES128, &right(&first)), OK);
    assert_eq!(challenge(&mut c, AES128), first);
    assert_eq!(respond(&mut c, AES128, &right(&first)), OK);
}

/// The symmetric Card Authentication key (`9E` with an AES or Triple DES algorithm) is not built.
#[test]
fn a_symmetric_algorithm_with_the_card_authentication_key_is_6a86() {
    let mut c = card();
    for algorithm in [0x00, 0x03, 0x08, 0x0A, 0x0C] {
        let data = tlv(0x7C, &[0x81, 0x00]);
        let cmd = Command::new(0x00, 0x87, algorithm, 0x9E)
            .with_data(&data)
            .with_le(256);
        assert_eq!(send(&mut c, &cmd), (vec![], BAD_P1_P2));
    }
    assert_eq!(c.applet.backend().draws, 0);
}
