//! GENERATE ASYMMETRIC KEY PAIR behind the administrator status. No public call sets that status, so these
//! tests are inside the crate and set the field. Every byte is CONSTRUCTED: the public keys are a counting
//! pattern from a mock, not keys.

use piv_model::{AlgorithmId, ControlReference, KeyRef, MechanismId, PIV_AID, PublicKey};

use crate::{KeyBackend, KeyError, MAX_RESPONSE_LEN, PivApplet};

/// The low byte of `i`: the constructed counting pattern.
const fn low(i: usize) -> u8 {
    i.to_le_bytes()[0]
}

#[derive(Default)]
struct Mock {
    calls: usize,
    last: Option<(KeyRef, MechanismId)>,
    fail: Option<KeyError>,
    short_by: usize,
    /// The public key is that of an EC point: its first byte is `04`.
    point: bool,
}

impl KeyBackend for Mock {
    fn generate(
        &mut self,
        key: KeyRef,
        mechanism: MechanismId,
        public: &mut [u8],
    ) -> Result<usize, KeyError> {
        self.calls += 1;
        self.last = Some((key, mechanism));
        if let Some(e) = self.fail {
            return Err(e);
        }
        for (i, b) in public.iter_mut().enumerate() {
            *b = low(i);
        }
        if self.point {
            public[0] = 0x04;
        }
        Ok(public.len() - self.short_by)
    }

    fn sign(
        &mut self,
        _: KeyRef,
        _: AlgorithmId,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, KeyError> {
        Err(KeyError::Failed)
    }

    fn agree(
        &mut self,
        _: KeyRef,
        _: AlgorithmId,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, KeyError> {
        Err(KeyError::Failed)
    }
}

fn admin() -> PivApplet<'static, Mock> {
    let mut applet = PivApplet::new().with_backend(Mock::default());
    let mut select = [0; 17];
    select[..5].copy_from_slice(&[0x00, 0xA4, 0x04, 0x00, 0x0B]);
    select[5..16].copy_from_slice(&PIV_AID);
    let mut out = [0; MAX_RESPONSE_LEN];
    applet.process(&select, &mut out).unwrap();
    applet.state.security_mut().unwrap().admin_authenticated = true;
    applet
}

/// Sends one APDU and returns the response.
fn run<'o>(
    applet: &mut PivApplet<'_, Mock>,
    command: &[u8],
    out: &'o mut [u8; MAX_RESPONSE_LEN],
) -> &'o [u8] {
    let n = applet.process(command, out).unwrap();
    &out[..n]
}

/// `00 47 00 9A 05 AC 03 80 01 <mechanism> 00`.
const fn generate(p2: u8, mechanism: u8) -> [u8; 11] {
    [
        0x00, 0x47, 0x00, p2, 0x05, 0xAC, 0x03, 0x80, 0x01, mechanism, 0x00,
    ]
}

#[test]
fn an_ecc_key_pair_is_answered_in_tag_7f49_and_86() {
    for (mechanism, point) in [(0x11u8, 65u8), (0x14, 97)] {
        let mut a = admin();
        let mut out = [0; MAX_RESPONSE_LEN];
        let r = run(&mut a, &generate(0x9A, mechanism), &mut out);
        assert_eq!(r[..5], [0x7F, 0x49, point + 2, 0x86, point]);
        assert_eq!(r.len(), 5 + usize::from(point) + 2);
        assert!(
            r[5..r.len() - 2]
                .iter()
                .enumerate()
                .all(|(i, b)| *b == low(i))
        );
        assert_eq!(r[r.len() - 2..], [0x90, 0x00]);
        let expected = MechanismId::from_byte(mechanism).unwrap();
        assert_eq!(a.backend.last, Some((KeyRef::PIV_AUTH, expected)));
    }
}

#[test]
fn an_rsa_public_key_has_81_and_82_and_needs_get_response() {
    // (mechanism, outer length, modulus length)
    for (mechanism, outer, modulus) in [(0x07u8, 0x0109usize, 256usize), (0x05, 0x0189, 384)] {
        let mut a = admin();
        let mut whole = [0u8; 600];
        let mut len = 0;
        let mut out = [0; MAX_RESPONSE_LEN];
        let mut r = run(&mut a, &generate(0x9C, mechanism), &mut out);
        loop {
            let (data, sw) = r.split_at(r.len() - 2);
            whole[len..len + data.len()].copy_from_slice(data);
            len += data.len();
            if sw[0] != 0x61 {
                assert_eq!(sw, [0x90, 0x00]);
                break;
            }
            r = run(&mut a, &[0x00, 0xC0, 0x00, 0x00, 0x00], &mut out);
        }
        let whole = &whole[..len];
        let [oh, ol] = u16::try_from(outer).unwrap().to_be_bytes();
        let [mh, ml] = u16::try_from(modulus).unwrap().to_be_bytes();
        assert_eq!(whole[..9], [0x7F, 0x49, 0x82, oh, ol, 0x81, 0x82, mh, ml]);
        assert!(
            whole[9..9 + modulus]
                .iter()
                .enumerate()
                .all(|(i, b)| *b == low(i))
        );
        assert_eq!(whole[9 + modulus..], [0x82, 0x03, 0x01, 0x00, 0x01]);
    }
}

/// The command data is written by `piv-model` and the answer read by it; the literal bytes of both are in the
/// two tests above and `generate`.
#[test]
fn a_host_using_piv_model_generates_every_mechanism() {
    for (mechanism, len) in [
        (MechanismId::EccP256, 65),
        (MechanismId::EccP384, 97),
        (MechanismId::Rsa2048, 256),
        (MechanismId::Rsa3072, 384),
    ] {
        let exponent: &[u8] = &[0x01, 0x00, 0x01];
        let request = ControlReference {
            mechanism,
            parameter: mechanism.takes_exponent().then_some(exponent),
        };
        let mut command = [0u8; 20];
        command[..4].copy_from_slice(&[0x00, 0x47, 0x00, 0x9A]);
        let n = request.write(&mut command[5..]).unwrap();
        command[4] = low(n);
        let mut a = admin();
        a.backend.point = !mechanism.takes_exponent();
        let mut out = [0; MAX_RESPONSE_LEN];
        let mut whole = [0u8; 600];
        let mut at = 0;
        let mut r = run(&mut a, &command[..=5 + n], &mut out);
        loop {
            let (data, sw) = r.split_at(r.len() - 2);
            whole[at..at + data.len()].copy_from_slice(data);
            at += data.len();
            if sw[0] != 0x61 {
                assert_eq!(sw, [0x90, 0x00]);
                break;
            }
            r = run(&mut a, &[0x00, 0xC0, 0x00, 0x00, 0x00], &mut out);
        }
        match PublicKey::parse(mechanism, &whole[..at]).unwrap() {
            PublicKey::Rsa {
                modulus,
                exponent: e,
            } => assert_eq!((modulus.len(), e), (len, exponent)),
            PublicKey::Ecc { point } => assert_eq!(point.len(), len),
        }
        assert_eq!(a.backend.last, Some((KeyRef::PIV_AUTH, mechanism)));
    }
}

#[test]
fn without_the_administrator_status_nothing_is_generated() {
    let mut a = admin();
    a.state.security_mut().unwrap().admin_authenticated = false;
    let mut out = [0; MAX_RESPONSE_LEN];
    assert_eq!(run(&mut a, &generate(0x9A, 0x11), &mut out), [0x69, 0x82]);
    assert_eq!(a.backend.calls, 0);
}

#[test]
fn a_reset_clears_the_administrator_status() {
    let mut a = admin();
    a.reset();
    assert!(!a.state.context().security.admin_authenticated);
}

#[test]
fn p1_p2_and_the_secure_messaging_key() {
    let mut a = admin();
    let mut out = [0; MAX_RESPONSE_LEN];
    let mut wrong_p1 = generate(0x9A, 0x11);
    wrong_p1[2] = 0x01;
    assert_eq!(run(&mut a, &wrong_p1, &mut out), [0x6A, 0x86]);
    for p2 in [0x9B, 0x82, 0x95, 0x80, 0x00] {
        assert_eq!(
            run(&mut a, &generate(p2, 0x11), &mut out),
            [0x6A, 0x86],
            "{p2:02X}"
        );
    }
    assert_eq!(run(&mut a, &generate(0x04, 0x11), &mut out), [0x6A, 0x81]);
    assert_eq!(a.backend.calls, 0);
}

#[test]
fn a_bad_control_reference_template_is_6a80() {
    let bad: [&[u8]; 11] = [
        // padding inside the template
        &[0xAC, 0x04, 0x80, 0x01, 0x11, 0x00],
        &[0xAC, 0x03, 0x80, 0x01, 0x06],
        &[0xAC, 0x03, 0x81, 0x01, 0x11],
        &[0xAC, 0x06, 0x80, 0x01, 0x11, 0x80, 0x01, 0x11],
        &[0xAC, 0x06, 0x80, 0x01, 0x11, 0x81, 0x01, 0x03],
        // an ECC mechanism takes no parameter, not even 65537
        &[0xAC, 0x08, 0x80, 0x01, 0x11, 0x81, 0x03, 0x01, 0x00, 0x01],
        &[0xAC, 0x06, 0x80, 0x01, 0x07, 0x81, 0x01, 0x03],
        &[0xAC, 0x03, 0x80, 0x01, 0x11, 0x00, 0x99, 0x00],
        &[0xAD, 0x03, 0x80, 0x01, 0x11],
        &[0xAC, 0x06, 0x80, 0x01, 0x11, 0x82, 0x01, 0x00],
        &[],
    ];
    for data in bad {
        let mut a = admin();
        let mut command = [0u8; 20];
        command[..4].copy_from_slice(&[0x00, 0x47, 0x00, 0x9A]);
        let mut n = 4;
        if !data.is_empty() {
            command[n] = low(data.len());
            command[n + 1..n + 1 + data.len()].copy_from_slice(data);
            n += 1 + data.len();
        }
        let mut out = [0; MAX_RESPONSE_LEN];
        assert_eq!(
            run(&mut a, &command[..n], &mut out),
            [0x6A, 0x80],
            "{data:02X?}"
        );
        assert_eq!(a.backend.calls, 0);
    }
}

/// Sends GENERATE for `9A` with the data field `data` and no Le.
fn generate_with<'o>(
    applet: &mut PivApplet<'_, Mock>,
    data: &[u8],
    out: &'o mut [u8; MAX_RESPONSE_LEN],
) -> &'o [u8] {
    let mut command = [0u8; 40];
    command[..4].copy_from_slice(&[0x00, 0x47, 0x00, 0x9A]);
    command[4] = low(data.len());
    command[5..5 + data.len()].copy_from_slice(data);
    run(applet, &command[..5 + data.len()], out)
}

/// SP 800-73-5 Part 2 §3.3.2, Table 11. CONSTRUCTED.
#[test]
fn an_empty_repeated_or_missized_object_of_the_template_is_6a80() {
    let bad: [&[u8]; 6] = [
        &[0xAC, 0x00],
        &[0xAC, 0x02, 0x80, 0x00],
        &[0xAC, 0x04, 0x80, 0x02, 0x07, 0x07],
        &[0xAC, 0x05, 0x80, 0x01, 0x07, 0x81, 0x00],
        &[
            0xAC, 0x0D, 0x80, 0x01, 0x07, 0x81, 0x03, 0x01, 0x00, 0x01, 0x81, 0x03, 0x01, 0x00,
            0x01,
        ],
        // two templates
        &[0xAC, 0x03, 0x80, 0x01, 0x11, 0xAC, 0x03, 0x80, 0x01, 0x11],
    ];
    for data in bad {
        let mut a = admin();
        let mut out = [0; MAX_RESPONSE_LEN];
        assert_eq!(
            generate_with(&mut a, data, &mut out),
            [0x6A, 0x80],
            "{data:02X?}"
        );
        assert_eq!(a.backend.calls, 0);
    }
}

/// SP 800-73-5 Part 2 §3.3.2, Table 11 states no order; ISO/IEC 7816-4:2005 §5.2.2.1 (padding).
/// CONSTRUCTED.
#[test]
fn the_template_is_read_in_either_order_and_between_padding() {
    let good: [&[u8]; 2] = [
        &[0xAC, 0x08, 0x81, 0x03, 0x01, 0x00, 0x01, 0x80, 0x01, 0x07],
        &[0x00, 0xFF, 0xAC, 0x03, 0x80, 0x01, 0x07, 0xFF, 0x00],
    ];
    for data in good {
        let mut a = admin();
        let mut out = [0; MAX_RESPONSE_LEN];
        assert_eq!(
            generate_with(&mut a, data, &mut out)[..2],
            [0x7F, 0x49],
            "{data:02X?}"
        );
        assert_eq!(a.backend.calls, 1);
    }
}

#[test]
fn the_exponent_65537_may_be_named() {
    let mut a = admin();
    let command = [
        0x00, 0x47, 0x00, 0x9A, 0x0A, 0xAC, 0x08, 0x80, 0x01, 0x07, 0x81, 0x03, 0x01, 0x00, 0x01,
        0x00,
    ];
    let mut out = [0; MAX_RESPONSE_LEN];
    assert_eq!(run(&mut a, &command, &mut out)[..2], [0x7F, 0x49]);
}

#[test]
fn a_chained_generate_is_collected() {
    let mut a = admin();
    let mut out = [0; MAX_RESPONSE_LEN];
    let first = [0x10, 0x47, 0x00, 0x9A, 0x02, 0xAC, 0x03];
    assert_eq!(run(&mut a, &first, &mut out), [0x90, 0x00]);
    assert_eq!(a.backend.calls, 0);
    let last = [0x00, 0x47, 0x00, 0x9A, 0x03, 0x80, 0x01, 0x11, 0x00];
    assert_eq!(run(&mut a, &last, &mut out)[..2], [0x7F, 0x49]);
}

#[test]
fn a_backend_error_or_a_wrong_length_is_a_status_word() {
    for (error, sw) in [
        (KeyError::Algorithm, [0x6A, 0x86]),
        (KeyError::Unsupported, [0x6A, 0x81]),
        (KeyError::Failed, [0x6F, 0x00]),
    ] {
        let mut a = admin();
        a.backend.fail = Some(error);
        let mut out = [0; MAX_RESPONSE_LEN];
        assert_eq!(run(&mut a, &generate(0x9A, 0x11), &mut out), sw);
    }
    let mut a = admin();
    a.backend.short_by = 1;
    let mut out = [0; MAX_RESPONSE_LEN];
    assert_eq!(run(&mut a, &generate(0x9A, 0x11), &mut out), [0x6F, 0x00]);
}

#[test]
fn a_buffer_too_small_generates_nothing() {
    let mut a = admin();
    let mut out = [0; 100];
    assert!(a.process(&generate(0x9A, 0x11), &mut out).is_err());
    assert_eq!(a.backend.calls, 0);
}

#[test]
fn a_response_no_longer_awaited_is_not_kept() {
    let mut a = admin();
    let mut out = [0; MAX_RESPONSE_LEN];
    run(&mut a, &generate(0x9A, 0x07), &mut out);
    assert!(a.computed.iter().any(|b| *b != 0), "still pending");
    run(&mut a, &[0x00, 0x20, 0x00, 0x80], &mut out);
    assert!(a.computed.iter().all(|b| *b == 0));

    // The same for the data of a chain.
    run(
        &mut a,
        &[0x10, 0x87, 0x07, 0x9E, 0x02, 0x7C, 0x82],
        &mut out,
    );
    assert!(a.chain_data.iter().any(|b| *b != 0));
    run(&mut a, &[0x00, 0x20, 0x00, 0x80], &mut out);
    assert!(a.chain_data.iter().all(|b| *b == 0));
}

#[test]
fn a_reset_drops_a_chain_and_a_pending_response() {
    let mut a = admin();
    let mut out = [0; MAX_RESPONSE_LEN];
    run(
        &mut a,
        &[0x10, 0x87, 0x07, 0x9E, 0x02, 0x7C, 0x82],
        &mut out,
    );
    assert!(a.state.chain.is_some());
    a.reset();
    assert!(a.state.chain.is_none());
    assert!(a.chain_data.iter().all(|b| *b == 0));

    let mut a = admin();
    run(&mut a, &generate(0x9A, 0x07), &mut out);
    a.reset();
    assert!(a.state.pending.is_none());
    assert!(a.computed.iter().all(|b| *b == 0));
}

/// A backend that can draw a challenge and do nothing else.
struct Draws;

impl KeyBackend for Draws {
    fn generate(&mut self, _: KeyRef, _: MechanismId, _: &mut [u8]) -> Result<usize, KeyError> {
        Err(KeyError::Failed)
    }

    fn sign(
        &mut self,
        _: KeyRef,
        _: AlgorithmId,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, KeyError> {
        Err(KeyError::Failed)
    }

    fn agree(
        &mut self,
        _: KeyRef,
        _: AlgorithmId,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, KeyError> {
        Err(KeyError::Failed)
    }

    fn random(&mut self, out: &mut [u8]) -> Result<(), KeyError> {
        out.fill(1);
        Ok(())
    }
}

#[test]
fn a_reset_and_a_new_pin_discard_an_authentication_begun() {
    let mut select = [0; 17];
    select[..5].copy_from_slice(&[0x00, 0xA4, 0x04, 0x00, 0x0B]);
    select[5..16].copy_from_slice(&PIV_AID);
    let request = [0x00, 0x87, 0x08, 0x9B, 0x04, 0x7C, 0x02, 0x81, 0x00, 0x00];
    let mut out = [0; MAX_RESPONSE_LEN];
    for forget in [false, true] {
        let mut applet = PivApplet::new();
        if forget {
            // `with_pin` is offered before a backend is given: the state is moved over afterwards.
            let mut begun = PivApplet::new().with_backend(Draws);
            begun.process(&select, &mut out).unwrap();
            begun.process(&request, &mut out).unwrap();
            applet.state = begun.state;
            assert!(applet.state.exchange.is_some());
            let applet = applet.with_pin(b"000000", 3).unwrap();
            assert!(applet.state.exchange.is_none());
        } else {
            let mut applet = applet.with_backend(Draws);
            applet.process(&select, &mut out).unwrap();
            applet.process(&request, &mut out).unwrap();
            assert!(applet.state.exchange.is_some());
            applet.reset();
            assert!(applet.state.exchange.is_none());
        }
    }
}
