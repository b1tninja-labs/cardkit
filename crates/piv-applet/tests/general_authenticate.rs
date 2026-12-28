//! GENERAL AUTHENTICATE through `apdu-exchange` and, for chain edge cases, through `process`.
//!
//! Every byte string is CONSTRUCTED from the command syntax of SP 800-73-5 Part 2 §3.2.4 and Appendix A.4 and
//! A.5 (the layouts of the templates); none is copied from the standard. The backend is a mock: its
//! "signatures", "shared secrets" and input blocks are CONSTRUCTED patterns, not cryptography.

mod common;

use apdu_core::{Command, StatusWord};
use common::{CHUID_TAG_LIST, Card, get_data, select, send};
use piv_applet::{KeyBackend, KeyError, MAX_CHAINED_DATA_LEN, MAX_RESPONSE_LEN, PivApplet};
use piv_model::{AlgorithmId, KeyRef, MechanismId, PIV_AID};

const PIN: &[u8] = b"000000";
const PIN_DATA: [u8; 8] = [0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0xFF, 0xFF];

#[derive(Debug, PartialEq)]
enum Call {
    Sign(KeyRef, AlgorithmId, Vec<u8>),
    Agree(KeyRef, AlgorithmId, Vec<u8>),
}

#[derive(Default)]
struct Mock {
    calls: Vec<Call>,
    fail: Option<KeyError>,
    /// The length to claim instead of the length of the output slice.
    claim: Option<usize>,
}

impl Mock {
    fn answer(&self, fill: u8, out: &mut [u8]) -> Result<usize, KeyError> {
        if let Some(e) = self.fail {
            return Err(e);
        }
        out.fill(fill);
        Ok(self.claim.unwrap_or(out.len()))
    }
}

impl KeyBackend for Mock {
    fn generate(&mut self, _: KeyRef, _: MechanismId, _: &mut [u8]) -> Result<usize, KeyError> {
        panic!("GENERATE is not reachable without an administrator")
    }

    fn sign(
        &mut self,
        key: KeyRef,
        algorithm: AlgorithmId,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, KeyError> {
        self.calls.push(Call::Sign(key, algorithm, input.to_vec()));
        self.answer(0x5A, out)
    }

    fn agree(
        &mut self,
        key: KeyRef,
        algorithm: AlgorithmId,
        peer: &[u8],
        out: &mut [u8],
    ) -> Result<usize, KeyError> {
        self.calls.push(Call::Agree(key, algorithm, peer.to_vec()));
        self.answer(0xA5, out)
    }
}

/// A selected card with a PIN, not yet verified.
fn card() -> Card<'static, Mock> {
    let mut c = Card {
        applet: PivApplet::new()
            .with_pin(PIN, 3)
            .unwrap()
            .with_backend(Mock::default()),
        sent: Vec::new(),
    };
    send(&mut c, &select(&PIV_AID));
    c.sent.clear();
    c
}

fn verified() -> Card<'static, Mock> {
    let mut c = card();
    verify(&mut c);
    c
}

fn verify(c: &mut Card<'_, Mock>) {
    let cmd = Command::new(0x00, 0x20, 0x00, 0x80).with_data(&PIN_DATA);
    assert_eq!(send(c, &cmd).1, StatusWord::SUCCESS);
}

fn len_field(n: usize) -> Vec<u8> {
    let [.., high, low] = n.to_be_bytes();
    match n {
        0..=0x7F => vec![low],
        0x80..=0xFF => vec![0x81, low],
        _ => vec![0x82, high, low],
    }
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(len_field(value.len()));
    out.extend_from_slice(value);
    out
}

/// `7C { 82 00, tag value }`.
fn template(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut inner = vec![0x82, 0x00];
    inner.extend(tlv(tag, value));
    tlv(0x7C, &inner)
}

fn response(value: &[u8]) -> Vec<u8> {
    tlv(0x7C, &tlv(0x82, value))
}

/// A constructed uncompressed point of `len` bytes.
fn point(len: usize) -> Vec<u8> {
    let mut p = vec![0x11; len];
    p[0] = 0x04;
    p
}

fn ga(c: &mut Card<'_, Mock>, p1: u8, p2: u8, data: &[u8]) -> (Vec<u8>, StatusWord) {
    let cmd = Command::new(0x00, 0x87, p1, p2)
        .with_data(data)
        .with_le(256);
    send(c, &cmd)
}

/// One APDU straight into the applet.
fn raw(c: &mut Card<'_, Mock>, command: &[u8]) -> Vec<u8> {
    let mut out = [0; MAX_RESPONSE_LEN];
    let n = c.applet.process(command, &mut out).unwrap();
    out[..n].to_vec()
}

/// A short command APDU; `le` appends an Le of `00`.
fn apdu(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8], le: bool) -> Vec<u8> {
    let mut a = vec![cla, ins, p1, p2];
    if !data.is_empty() {
        a.push(u8::try_from(data.len()).unwrap());
        a.extend_from_slice(data);
    }
    if le {
        a.push(0x00);
    }
    a
}

const EC_HASH: [u8; 32] = [0x22; 32];

#[test]
fn an_rsa_signature_is_chained_in_and_read_out_with_get_response() {
    for (p1, modulus, algorithm) in [
        (0x07, 256, AlgorithmId::Rsa2048),
        (0x05, 384, AlgorithmId::Rsa3072),
    ] {
        let mut c = verified();
        c.sent.clear();
        let block: Vec<u8> = (0..modulus).map(|i: usize| i.to_le_bytes()[0]).collect();
        let (data, sw) = ga(&mut c, p1, 0x9A, &template(0x81, &block));
        assert_eq!(sw, StatusWord::SUCCESS);
        assert_eq!(data, response(&vec![0x5A; modulus]));
        assert_eq!(c.sent[0][..4], [0x10, 0x87, p1, 0x9A], "chained");
        assert!(c.sent.iter().any(|a| a[1] == 0xC0), "GET RESPONSE");
        assert_eq!(
            c.applet.backend().calls,
            vec![Call::Sign(KeyRef::PIV_AUTH, algorithm, block)]
        );
    }
}

#[test]
fn an_ecdsa_signature_of_a_hash() {
    for (p1, hash, signature, algorithm) in [
        (0x11, 32, 72, AlgorithmId::EccP256),
        (0x14, 48, 104, AlgorithmId::EccP384),
    ] {
        let mut c = verified();
        let (data, sw) = ga(&mut c, p1, 0x9A, &template(0x81, &vec![0x22; hash]));
        assert_eq!(sw, StatusWord::SUCCESS);
        // The mock fills all the room it is given: the longest DER signature the applet takes.
        assert_eq!(data, response(&vec![0x5A; signature]));
        assert_eq!(
            c.applet.backend().calls,
            vec![Call::Sign(KeyRef::PIV_AUTH, algorithm, vec![0x22; hash])]
        );
    }
}

#[test]
fn a_signature_shorter_than_the_room_is_sent_as_long_as_it_is() {
    let mut c = verified();
    c.applet = PivApplet::new().with_backend(Mock {
        claim: Some(70),
        ..Mock::default()
    });
    send(&mut c, &select(&PIV_AID));
    let (data, _) = ga(&mut c, 0x11, 0x9E, &template(0x81, &EC_HASH));
    assert_eq!(data, response(&[0x5A; 70]));
}

#[test]
fn ecdh_returns_the_shared_secret() {
    for (p1, point_len, z, algorithm) in [
        (0x11, 65, 32, AlgorithmId::EccP256),
        (0x14, 97, 48, AlgorithmId::EccP384),
    ] {
        for p2 in [0x9D, 0x82, 0x95] {
            let mut c = verified();
            let peer = point(point_len);
            let (data, sw) = ga(&mut c, p1, p2, &template(0x85, &peer));
            assert_eq!(sw, StatusWord::SUCCESS, "{p2:02X}");
            assert_eq!(data, response(&vec![0xA5; z]));
            assert_eq!(
                c.applet.backend().calls,
                vec![Call::Agree(KeyRef::new(p2).unwrap(), algorithm, peer)]
            );
        }
    }
}

#[test]
fn rsa_key_transport_is_the_private_operation() {
    let mut c = verified();
    let block = [0x33; 256];
    let (_, sw) = ga(&mut c, 0x07, 0x9D, &template(0x81, &block));
    assert_eq!(sw, StatusWord::SUCCESS);
    assert_eq!(
        c.applet.backend().calls,
        vec![Call::Sign(
            KeyRef::KEY_MANAGEMENT,
            AlgorithmId::Rsa2048,
            block.to_vec()
        )]
    );
}

#[test]
fn the_template_may_name_the_request_before_the_response() {
    let mut c = verified();
    let mut inner = tlv(0x81, &EC_HASH);
    inner.extend([0x82, 0x00]);
    assert_eq!(
        ga(&mut c, 0x11, 0x9A, &tlv(0x7C, &inner)).1,
        StatusWord::SUCCESS
    );
}

#[test]
fn keys_that_need_the_pin_are_6982_until_it_is_verified() {
    for p2 in [0x9A, 0x9C, 0x9D, 0x82] {
        let mut c = card();
        let data = template(0x81, &[0x44; 256]);
        assert_eq!(
            ga(&mut c, 0x07, p2, &data).1,
            StatusWord(0x6982),
            "{p2:02X}"
        );
        assert_eq!(c.applet.backend().calls, []);
    }
}

#[test]
fn the_card_authentication_key_needs_no_pin() {
    let mut c = card();
    assert_eq!(
        ga(&mut c, 0x11, 0x9E, &template(0x81, &EC_HASH)).1,
        StatusWord::SUCCESS
    );
}

#[test]
fn an_rsa_private_operation_with_the_card_authentication_key_needs_no_pin() {
    let mut c = card();
    let block = [0x33; 256];
    let (data, sw) = ga(&mut c, 0x07, 0x9E, &template(0x81, &block));
    assert_eq!(sw, StatusWord::SUCCESS);
    assert_eq!(data, response(&[0x5A; 256]));
    assert_eq!(
        c.applet.backend().calls,
        vec![Call::Sign(
            KeyRef::CARD_AUTH,
            AlgorithmId::Rsa2048,
            block.to_vec()
        )]
    );
}

#[test]
fn a_verified_pin_serves_the_authentication_key_again() {
    let mut c = verified();
    let data = template(0x81, &EC_HASH);
    for _ in 0..3 {
        assert_eq!(ga(&mut c, 0x11, 0x9A, &data).1, StatusWord::SUCCESS);
    }
}

#[test]
fn the_signature_key_takes_one_operation_for_each_verify() {
    let mut c = verified();
    let data = template(0x81, &EC_HASH);
    assert_eq!(ga(&mut c, 0x11, 0x9C, &data).1, StatusWord::SUCCESS);
    assert_eq!(ga(&mut c, 0x11, 0x9C, &data).1, StatusWord(0x6982));
    assert_eq!(c.applet.backend().calls.len(), 1);
    verify(&mut c);
    assert_eq!(ga(&mut c, 0x11, 0x9C, &data).1, StatusWord::SUCCESS);
}

#[test]
fn any_command_between_verify_and_the_signature_key_is_6982() {
    let data = template(0x81, &EC_HASH);
    let between: [&[u8]; 7] = [
        // the retry query
        &[0x00, 0x20, 0x00, 0x80],
        // SELECT again keeps the PIN verified, but is a command
        &[0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08],
        // GET DATA
        &[0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x02],
        // GET RESPONSE
        &[0x00, 0xC0, 0x00, 0x00, 0x00],
        // another key operation
        &[0x00, 0x87, 0x11, 0x9A],
        // secure messaging on GENERAL AUTHENTICATE
        &[0x0C, 0x87, 0x11, 0x9C],
        // malformed
        &[0x00, 0x87],
    ];
    for command in between {
        let mut c = verified();
        raw(&mut c, command);
        assert_eq!(
            ga(&mut c, 0x11, 0x9C, &data).1,
            StatusWord(0x6982),
            "{command:02X?}"
        );
        // The PIN itself is still verified: only "Always" was lost.
        assert!(c.applet.is_pin_verified());
    }
}

#[test]
fn a_chain_does_not_come_between_verify_and_the_signature_key() {
    let mut c = verified();
    let (_, sw) = ga(&mut c, 0x07, 0x9C, &template(0x81, &[0x44; 256]));
    assert_eq!(sw, StatusWord::SUCCESS);
    assert_eq!(c.applet.backend().calls.len(), 1);
}

#[test]
fn a_wrong_or_reset_pin_closes_the_signature_key() {
    let data = template(0x81, &EC_HASH);
    let mut c = verified();
    let wrong = [0x31, 0x31, 0x31, 0x31, 0x31, 0x31, 0xFF, 0xFF];
    raw(&mut c, &apdu(0x00, 0x20, 0x00, 0x80, &wrong, false));
    assert_eq!(ga(&mut c, 0x11, 0x9C, &data).1, StatusWord(0x6982));
    assert_eq!(ga(&mut c, 0x11, 0x9A, &data).1, StatusWord(0x6982));

    let mut c = verified();
    c.applet.reset();
    send(&mut c, &select(&PIV_AID));
    assert_eq!(ga(&mut c, 0x11, 0x9A, &data).1, StatusWord(0x6982));
}

/// Splits an ECDSA request for `9E` in two, runs `between`, and sends the second link.
fn interrupted(between: impl FnOnce(&mut Card<'_, Mock>)) -> (Vec<u8>, usize) {
    let mut c = card();
    let data = template(0x81, &EC_HASH);
    let (head, tail) = data.split_at(10);
    assert_eq!(
        raw(&mut c, &apdu(0x10, 0x87, 0x11, 0x9E, head, false)),
        [0x90, 0x00]
    );
    between(&mut c);
    let answer = raw(&mut c, &apdu(0x00, 0x87, 0x11, 0x9E, tail, true));
    (answer, c.applet.backend().calls.len())
}

#[test]
fn an_uninterrupted_chain_is_one_command() {
    let (answer, calls) = interrupted(|_| {});
    assert_eq!(answer[..2], [0x7C, 0x4A]);
    assert_eq!(calls, 1);
}

#[test]
fn an_interrupted_chain_has_no_effect() {
    let between: [&[u8]; 8] = [
        &[0x00, 0x20, 0x00, 0x80],
        &[0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08],
        &[0x00, 0xC0, 0x00, 0x00, 0x00],
        &[0x00, 0x24, 0x00, 0x80],
        &[0x00, 0x47, 0x00, 0x9A],
        &[0x00, 0x01, 0x00, 0x00],
        &[0x0C, 0x87, 0x11, 0x9E],
        &[0x00, 0x87],
    ];
    for command in between {
        let (answer, calls) = interrupted(|c| {
            raw(c, command);
        });
        // The second link alone is not a template.
        assert_eq!(answer, [0x6A, 0x80], "{command:02X?}");
        assert_eq!(calls, 0);
    }
    let (answer, calls) = interrupted(|c| {
        c.applet.reset();
        send(c, &select(&PIV_AID));
    });
    assert_eq!((answer, calls), (vec![0x6A, 0x80], 0));
}

#[test]
fn a_link_for_another_key_or_algorithm_ends_the_chain() {
    for (p1, p2) in [(0x14, 0x9E), (0x11, 0x9A)] {
        for cla in [0x00, 0x10] {
            let (answer, calls) = interrupted(|c| {
                assert_eq!(
                    raw(c, &apdu(cla, 0x87, p1, p2, &[0x00], false)),
                    [0x6A, 0x86]
                );
            });
            assert_eq!(answer, [0x6A, 0x80]);
            assert_eq!(calls, 0);
        }
    }
}

#[test]
fn a_chain_longer_than_the_room_is_refused_and_dropped() {
    let mut c = card();
    let link = [0u8; 255];
    for _ in 0..MAX_CHAINED_DATA_LEN / link.len() {
        assert_eq!(
            raw(&mut c, &apdu(0x10, 0x87, 0x11, 0x9E, &link, false)),
            [0x90, 0x00]
        );
    }
    assert_eq!(
        raw(&mut c, &apdu(0x10, 0x87, 0x11, 0x9E, &link, false)),
        [0x6A, 0x80]
    );
    let data = template(0x81, &EC_HASH);
    let whole = raw(&mut c, &apdu(0x00, 0x87, 0x11, 0x9E, &data, true));
    assert_eq!(whole[..2], [0x7C, 0x4A]);
}

#[test]
fn a_bad_template_is_6a80_and_uses_no_key() {
    let hash = tlv(0x81, &EC_HASH);
    let empty_response: &[u8] = &[0x82, 0x00];
    let join = |parts: &[&[u8]]| tlv(0x7C, &parts.concat());
    let mut trailing = template(0x81, &EC_HASH);
    trailing.extend([0x99, 0x00]);
    let mut wrong_prefix = point(65);
    wrong_prefix[0] = 0x02;
    let cases: Vec<(u8, u8, Vec<u8>)> = vec![
        (0x11, 0x9A, vec![]),
        (0x11, 0x9A, hash.clone()),
        (0x11, 0x9A, join(&[&hash])),
        (0x11, 0x9A, join(&[empty_response])),
        (0x11, 0x9A, join(&[&[0x82, 0x01, 0x00], &hash])),
        (0x11, 0x9A, join(&[empty_response, empty_response, &hash])),
        (0x11, 0x9A, join(&[empty_response, &hash, &hash])),
        (0x11, 0x9A, join(&[empty_response, &[0x81, 0x00]])),
        (0x11, 0x9A, join(&[&[0x80, 0x00], empty_response, &hash])),
        (
            0x11,
            0x9D,
            join(&[empty_response, &hash, &tlv(0x85, &point(65))]),
        ),
        (0x11, 0x9A, trailing),
        // no ECDSA with a key management key
        (0x11, 0x9D, template(0x81, &EC_HASH)),
        (0x11, 0x82, template(0x81, &EC_HASH)),
        // no exponentiation with 9A, 9C, 9E
        (0x11, 0x9A, template(0x85, &point(65))),
        (0x11, 0x9C, template(0x85, &point(65))),
        (0x11, 0x9E, template(0x85, &point(65))),
        // a hash longer than a coordinate
        (0x11, 0x9A, template(0x81, &[0x22; 33])),
        (0x14, 0x9A, template(0x81, &[0x22; 49])),
        // an RSA block not as long as the modulus
        (0x07, 0x9A, template(0x81, &[0x22; 255])),
        (0x07, 0x9A, template(0x81, &[0x22; 257])),
        (0x07, 0x9D, template(0x85, &[0x22; 256])),
        (0x11, 0x9D, template(0x85, &point(64))),
        (0x14, 0x9D, template(0x85, &point(65))),
        (0x11, 0x9D, template(0x85, &wrong_prefix)),
    ];
    for (p1, p2, data) in cases {
        let mut c = verified();
        assert_eq!(
            ga(&mut c, p1, p2, &data).1,
            StatusWord(0x6A80),
            "{p1:02X} {p2:02X} {data:02X?}"
        );
        assert_eq!(c.applet.backend().calls, []);
    }
}

/// `piv-model` reads all of these as a `7C` template (it does not check which objects a protocol needs); the
/// applet refuses them.
///
/// SP 800-73-5 Part 2 §3.2.4, Table 7. CONSTRUCTED.
#[test]
fn what_the_template_parser_allows_and_the_applet_does_not_is_6a80() {
    let hash = tlv(0x81, &EC_HASH);
    let peer = tlv(0x85, &point(65));
    let empty_response: &[u8] = &[0x82, 0x00];
    let join = |parts: &[&[u8]]| tlv(0x7C, &parts.concat());
    let cases: Vec<(u8, Vec<u8>)> = vec![
        // no object at all
        (0x9A, join(&[])),
        // an empty request beside a full one
        (0x9A, join(&[empty_response, &hash, &[0x85, 0x00]])),
        (0x9D, join(&[empty_response, &[0x81, 0x00], &peer])),
        // a witness with a value
        (0x9A, join(&[&[0x80, 0x01, 0x00], empty_response, &hash])),
        // an object Table 7 does not list
        (0x9A, join(&[empty_response, &hash, &[0x83, 0x00]])),
    ];
    for (p2, data) in cases {
        let mut c = verified();
        assert_eq!(
            ga(&mut c, 0x11, p2, &data).1,
            StatusWord(0x6A80),
            "{p2:02X} {data:02X?}"
        );
        assert_eq!(c.applet.backend().calls, []);
    }
}

#[test]
fn algorithm_and_key_reference_words() {
    let data = template(0x81, &EC_HASH);
    for (p1, p2, sw) in [
        // unknown algorithm, unknown key reference
        (0x99, 0x9A, 0x6A86),
        (0x11, 0x80, 0x6A86),
        (0x11, 0x00, 0x6A86),
        // a symmetric algorithm or a suite on an asymmetric key
        (0x08, 0x9A, 0x6A86),
        (0x27, 0x9A, 0x6A86),
        // RSA 1024 is for retired keys only
        (0x06, 0x9A, 0x6A86),
        // the secure messaging key: any algorithm but 27 and 2E
        (0x11, 0x04, 0x6A86),
        (0x07, 0x04, 0x6A86),
        // not built
        (0x27, 0x04, 0x6A81),
        (0x2E, 0x04, 0x6A81),
        // the administration key takes a symmetric algorithm only, and not this template (tests/admin.rs)
        (0x11, 0x9B, 0x6A86),
        (0x08, 0x9B, 0x6A80),
    ] {
        let mut c = verified();
        assert_eq!(
            ga(&mut c, p1, p2, &data).1,
            StatusWord(sw),
            "{p1:02X} {p2:02X}"
        );
        assert_eq!(c.applet.backend().calls, []);
    }
    // RSA 1024 on a retired key: its 128-byte result takes the `81 L` length form.
    let mut c = verified();
    let (data, sw) = ga(&mut c, 0x06, 0x82, &template(0x81, &[0x22; 128]));
    assert_eq!(sw, StatusWord::SUCCESS);
    assert_eq!(data, response(&[0x5A; 128]));
}

#[test]
fn a_backend_error_is_a_status_word() {
    for (error, sw) in [
        (KeyError::NoKey, 0x6A86),
        (KeyError::Algorithm, 0x6A86),
        (KeyError::Unsupported, 0x6A81),
        (KeyError::InvalidInput, 0x6A80),
        (KeyError::Failed, 0x6F00),
    ] {
        let mut c = card();
        c.applet = PivApplet::new().with_backend(Mock {
            fail: Some(error),
            ..Mock::default()
        });
        send(&mut c, &select(&PIV_AID));
        let got = ga(&mut c, 0x11, 0x9E, &template(0x81, &EC_HASH));
        assert_eq!(got, (vec![], StatusWord(sw)), "{error:?}");
    }
}

#[test]
fn a_backend_result_of_the_wrong_length_is_6f00() {
    for (p1, p2, data, claim) in [
        (0x07, 0x9E, template(0x81, &[0x22; 256]), 255),
        (0x11, 0x9E, template(0x81, &EC_HASH), 0),
        // one more than the longest DER signature of the curve
        (0x11, 0x9E, template(0x81, &EC_HASH), 73),
        (0x14, 0x9E, template(0x81, &[0x22; 48]), 105),
    ] {
        let mut c = card();
        c.applet = PivApplet::new().with_backend(Mock {
            claim: Some(claim),
            ..Mock::default()
        });
        send(&mut c, &select(&PIV_AID));
        assert_eq!(ga(&mut c, p1, p2, &data).1, StatusWord(0x6F00), "{claim}");
    }
}

#[test]
fn an_applet_without_keys_is_6a81() {
    let mut applet = PivApplet::new();
    let mut out = [0; MAX_RESPONSE_LEN];
    let select = apdu(0x00, 0xA4, 0x04, 0x00, &PIV_AID, true);
    applet.process(&select, &mut out).unwrap();
    let ga = apdu(0x00, 0x87, 0x11, 0x9E, &template(0x81, &EC_HASH), true);
    let n = applet.process(&ga, &mut out).unwrap();
    assert_eq!(out[..n], [0x6A, 0x81]);
}

#[test]
fn before_select_it_is_6a81_and_uses_no_key() {
    let mut c = card();
    c.applet.reset();
    assert_eq!(
        ga(&mut c, 0x11, 0x9E, &template(0x81, &EC_HASH)).1,
        StatusWord(0x6A81)
    );
    assert_eq!(c.applet.backend().calls, []);
}

#[test]
fn a_buffer_too_small_uses_no_key_and_changes_nothing() {
    let mut c = verified();
    let data = template(0x81, &EC_HASH);
    let command = apdu(0x00, 0x87, 0x11, 0x9C, &data, true);
    let mut small = [0; 100];
    assert!(c.applet.process(&command, &mut small).is_err());
    assert_eq!(c.applet.backend().calls, []);
    // "PIN Always" is not spent by the call that failed.
    assert_eq!(ga(&mut c, 0x11, 0x9C, &data).1, StatusWord::SUCCESS);

    // Nor is a chain lost.
    let mut c = card();
    let (head, tail) = data.split_at(10);
    raw(&mut c, &apdu(0x10, 0x87, 0x11, 0x9E, head, false));
    let last = apdu(0x00, 0x87, 0x11, 0x9E, tail, true);
    assert!(c.applet.process(&last, &mut small).is_err());
    assert_eq!(raw(&mut c, &last)[..2], [0x7C, 0x4A]);
}

#[test]
fn a_short_le_gets_the_first_part_not_6cxx() {
    let mut c = card();
    let mut command = apdu(0x00, 0x87, 0x11, 0x9E, &template(0x81, &EC_HASH), false);
    command.push(0x04);
    assert_eq!(raw(&mut c, &command), [0x7C, 0x4A, 0x82, 0x48, 0x61, 0x48]);
    let rest = raw(&mut c, &[0x00, 0xC0, 0x00, 0x00, 0x00]);
    assert_eq!(rest.len(), 72 + 2);
    assert_eq!(c.applet.backend().calls.len(), 1);
}

#[test]
fn a_computed_response_is_discarded_by_another_command() {
    let mut c = verified();
    let block = [0x22; 256];
    let data = template(0x81, &block);
    let (head, tail) = data.split_at(250);
    raw(&mut c, &apdu(0x10, 0x87, 0x07, 0x9A, head, false));
    let first = raw(&mut c, &apdu(0x00, 0x87, 0x07, 0x9A, tail, true));
    assert_eq!(first[first.len() - 2..], [0x61, 0x08]);
    send(&mut c, &get_data(&CHUID_TAG_LIST));
    assert_eq!(raw(&mut c, &[0x00, 0xC0, 0x00, 0x00, 0x08]), [0x69, 0x85]);
}

#[test]
fn generate_key_pair_is_refused_whatever_the_cardholder_does() {
    // The mock panics if it is asked to generate.
    let data = [0xAC, 0x03, 0x80, 0x01, 0x11];
    for mut c in [card(), verified()] {
        for p2 in [0x04, 0x9A, 0x9C, 0x9D, 0x9E] {
            let cmd = Command::new(0x00, 0x47, 0x00, p2)
                .with_data(&data)
                .with_le(256);
            assert_eq!(send(&mut c, &cmd), (vec![], StatusWord(0x6982)));
        }
    }
}

#[test]
fn a_generate_link_does_not_start_a_general_authenticate() {
    // The same P1 and P2, so only the instruction differs.
    let mut c = card();
    let data = template(0x81, &EC_HASH);
    let (head, tail) = data.split_at(10);
    assert_eq!(
        raw(&mut c, &apdu(0x10, 0x47, 0x11, 0x9E, head, false)),
        [0x90, 0x00]
    );
    assert_eq!(
        raw(&mut c, &apdu(0x00, 0x87, 0x11, 0x9E, tail, true)),
        [0x6A, 0x86]
    );
    assert_eq!(c.applet.backend().calls, []);
}

#[test]
fn a_link_with_no_data_is_refused_and_keeps_nothing_alive() {
    let data = template(0x81, &EC_HASH);
    // Straight after VERIFY: it does not carry "PIN Always" forward.
    let mut c = verified();
    assert_eq!(raw(&mut c, &[0x10, 0x87, 0x11, 0x9C]), [0x6A, 0x80]);
    assert_eq!(ga(&mut c, 0x11, 0x9C, &data).1, StatusWord(0x6982));

    // Within a chain, as a further link or as the last: the chain is dropped.
    for cla in [0x10, 0x00] {
        let mut c = card();
        let (head, tail) = data.split_at(10);
        raw(&mut c, &apdu(0x10, 0x87, 0x11, 0x9E, head, false));
        assert_eq!(raw(&mut c, &[cla, 0x87, 0x11, 0x9E]), [0x6A, 0x80]);
        let last = apdu(0x00, 0x87, 0x11, 0x9E, tail, true);
        assert_eq!(raw(&mut c, &last), [0x6A, 0x80]);
        assert_eq!(c.applet.backend().calls, []);
    }

    // The links already hold the whole template: an empty last link still does not run it.
    let mut c = card();
    raw(&mut c, &apdu(0x10, 0x87, 0x11, 0x9E, &data, false));
    assert_eq!(raw(&mut c, &[0x00, 0x87, 0x11, 0x9E]), [0x6A, 0x80]);
    assert_eq!(c.applet.backend().calls, []);
}

#[test]
fn padding_may_surround_the_template_but_not_lie_inside_it() {
    let hash = tlv(0x81, &EC_HASH);
    let empty: &[u8] = &[0x82, 0x00];
    let mut around = vec![0x00, 0xFF];
    around.extend(template(0x81, &EC_HASH));
    around.extend([0x00, 0xFF]);
    let mut c = card();
    assert_eq!(ga(&mut c, 0x11, 0x9E, &around).1, StatusWord::SUCCESS);

    for pad in [0x00, 0xFF] {
        let pad: &[u8] = &[pad];
        for inner in [
            [pad, empty, &hash].concat(),
            [empty, pad, &hash].concat(),
            [empty, &hash, pad].concat(),
        ] {
            let mut c = card();
            let got = ga(&mut c, 0x11, 0x9E, &tlv(0x7C, &inner)).1;
            assert_eq!(got, StatusWord(0x6A80), "{inner:02X?}");
            assert_eq!(c.applet.backend().calls, []);
        }
    }
}

#[test]
fn debug_output_has_no_key_operation_data() {
    let mut c = card();
    let (head, _) = [0xC3u8; 40].split_at(20);
    raw(&mut c, &apdu(0x10, 0x87, 0x11, 0x9E, head, false));
    let debug = format!("{:?}", c.applet);
    assert!(!debug.contains("195"), "{debug}");

    // A computed response still pending: the mock's signature is bytes of `5A`, 90.
    let mut c = card();
    let mut command = apdu(0x00, 0x87, 0x11, 0x9E, &template(0x81, &EC_HASH), false);
    command.push(0x04);
    assert_eq!(raw(&mut c, &command)[4..], [0x61, 0x48]);
    let debug = format!("{:?}", c.applet);
    assert!(!debug.contains("90"), "{debug}");
}

/// ISO/IEC 7816-4:2005 §5.1 gives a command without Le no response data. This applet holds SELECT and GET DATA
/// to that, not GENERAL AUTHENTICATE (ROADMAP). The command is CONSTRUCTED: an ECDSA request without Le.
#[test]
fn general_authenticate_without_le_still_returns_the_result() {
    let mut c = verified();
    let data = template(0x81, &[0x11; 32]);
    let answer = raw(&mut c, &apdu(0x00, 0x87, 0x11, 0x9A, &data, false));
    assert!(answer.len() > 2);
    assert_eq!(answer[0], 0x7C);
    assert_eq!(answer[answer.len() - 2..], [0x90, 0x00]);
}

/// The first link of a chain discards what was pending, and the roll-back of the chain does not bring it back.
#[test]
fn the_first_link_of_a_chain_discards_a_pending_response() {
    let mut c = verified();
    let data = template(0x81, &[0x11; 256]);
    let (first, second) = data.split_at(200);
    let link = apdu(0x10, 0x87, 0x07, 0x9A, first, false);
    assert_eq!(raw(&mut c, &link), [0x90, 0x00]);
    let last = apdu(0x00, 0x87, 0x07, 0x9A, second, true);
    let answer = raw(&mut c, &last);
    assert_eq!(answer[answer.len() - 2], 0x61, "a response is pending");
    // A first link, then a command that rolls the chain back.
    assert_eq!(raw(&mut c, &link), [0x90, 0x00]);
    let get_response = [0x00, 0xC0, 0x00, 0x00, 0x00];
    assert_eq!(raw(&mut c, &get_response), [0x69, 0x85]);
}
