//! Authentication of the PIV Card Application Administrator: GENERAL AUTHENTICATE with key reference `9B`.
//!
//! Two protocols, both symmetric and both over one cipher block. In the first (SP 800-73-5 Part 2 Appendix A.1)
//! the card sends a challenge and the administrator returns it encrypted. In the second (A.2, mutual) the card
//! sends an encrypted witness, the administrator returns it decrypted with a challenge of its own, and the card
//! returns that challenge encrypted. The random bytes and the cipher are the [`KeyBackend`]'s.

use apdu_core::{Command, Error, StatusWord};
use piv_model::{AlgorithmId, DynamicAuthentication, Era, Family, KeyRef, StatusWord as PivStatus};

use crate::applet::{PivApplet, refuse, word};
use crate::backend::KeyBackend;
use crate::keys::{check_room, key_error_word};
use crate::store::ObjectStore;
use crate::wipe::wipe;

/// The longest cipher block: 16 bytes, AES. SP 800-38B Appendix B (128 bits); SP 800-73-5 Part 2 Appendix A.2
/// shows 16-byte values for algorithm `08`.
const MAX_BLOCK_LEN: usize = 16;

/// Which answer the card is waiting for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sent {
    /// A clear challenge; the answer is its encryption (Appendix A.1).
    Challenge,
    /// An encrypted witness; the answer is its decryption (Appendix A.2).
    Witness,
}

/// The one authentication begun and not yet answered: what the card drew, for which channel and algorithm.
/// It is used once, by the next GENERAL AUTHENTICATE with `9B`, and any command but that one and GET RESPONSE
/// discards it.
#[derive(Clone, Copy)]
pub(crate) struct Exchange {
    channel: u8,
    algorithm: AlgorithmId,
    sent: Sent,
    /// The clear bytes, the first [`block_len`] of them.
    value: [u8; MAX_BLOCK_LEN],
}

impl Exchange {
    /// The logical channel the authentication was begun on.
    pub(crate) const fn channel(&self) -> u8 {
        self.channel
    }
}

/// The block length of a symmetric algorithm: 16 bytes for AES, 8 for Triple DES. `None` for any other.
///
/// SP 800-38B Appendix B (block sizes of 128 and 64 bits); SP 800-78-5 §6.2, Table 9.
const fn block_len(algorithm: AlgorithmId) -> Option<usize> {
    match algorithm.family() {
        Family::Aes => Some(16),
        Family::TripleDes => Some(8),
        _ => None,
    }
}

/// Whether two byte strings are equal, looking at every byte whatever the first difference is. The lengths are
/// not secret. Best effort, as [`wipe`] is: `black_box` is a hint.
fn equal(a: &[u8], b: &[u8]) -> bool {
    let difference = a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y));
    a.len() == b.len() && core::hint::black_box(difference) == 0
}

impl<B: KeyBackend, S: ObjectStore> PivApplet<'_, B, S> {
    pub(crate) fn set_admin_authenticated(&mut self, authenticated: bool) {
        if let Some(security) = self.state.security_mut() {
            security.admin_authenticated = authenticated;
        }
    }

    /// GENERAL AUTHENTICATE with `9B`. `exchange` is what this channel had outstanding; it is gone after this
    /// call whatever happens. The security status of `9B` is FALSE from here until an answer is right: "An
    /// aborted or failed execution of an authentication protocol SHALL set the security status indicator ...
    /// to FALSE".
    ///
    /// SP 800-73-5 Part 2 §2.4.2, §3.2.4 (Table 7), Appendix A.1 and A.2.
    pub(crate) fn authenticate_administrator(
        &mut self,
        cmd: &Command<'_>,
        data: &[u8],
        exchange: Option<Exchange>,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        self.set_admin_authenticated(false);
        // SP 800-78-5 §6.3, Table 10, "through 2030", as for the other keys.
        let Some((algorithm, n)) = AlgorithmId::from_byte(cmd.p1)
            .filter(|a| a.allowed_for(KeyRef::ADMIN, Era::Through2030))
            .and_then(|a| Some((a, block_len(a)?)))
        else {
            return refuse(StatusWord(PivStatus::INCORRECT_P1_P2.0), out);
        };
        let incorrect_data = StatusWord(PivStatus::INCORRECT_COMMAND_DATA.0);
        let Ok(template) = DynamicAuthentication::parse(data) else {
            return refuse(incorrect_data, out);
        };
        let awaited = exchange.filter(|e| e.algorithm == algorithm);
        match (
            template.witness,
            template.challenge,
            template.response,
            template.exponentiation,
        ) {
            // A request: an empty `81` or `80` (Appendix A.1 and A.2, the first command).
            (None, Some([]), None, None) => self.begin(cmd, algorithm, n, Sent::Challenge, out),
            (Some([]), None, None, None) => self.begin(cmd, algorithm, n, Sent::Witness, out),
            // The second command of Appendix A.1: the challenge, encrypted.
            (None, None, Some(response), None) if response.len() == n => {
                self.check_response(awaited, response, out)
            }
            // The second command of Appendix A.2: the witness and a challenge. Table 23 also shows an empty
            // `82`, which its own `7C` length leaves out and which clients do not send: with or without it.
            (Some(witness), Some(challenge), None | Some([]), None)
                if witness.len() == n && challenge.len() == n =>
            {
                self.check_witness(cmd, awaited, witness, challenge, out)
            }
            _ => refuse(incorrect_data, out),
        }
    }

    /// Draws `n` random bytes and sends them, clear as a challenge or encrypted as a witness.
    fn begin(
        &mut self,
        cmd: &Command<'_>,
        algorithm: AlgorithmId,
        n: usize,
        sent: Sent,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        check_room(cmd.le, out)?;
        let mut value = [0; MAX_BLOCK_LEN];
        if let Err(e) = self.backend.random(&mut value[..n]) {
            return refuse(key_error_word(e), out);
        }
        // The witness is the secret: what is sent starts empty, so that a backend that writes nothing gives
        // nothing away.
        let mut shown = [0; MAX_BLOCK_LEN];
        if sent == Sent::Challenge {
            shown = value;
        }
        if sent == Sent::Witness {
            match self
                .backend
                .encrypt_block(KeyRef::ADMIN, algorithm, &value[..n], &mut shown[..n])
            {
                Ok(len) if len == n => {}
                Ok(_) => return refuse(word::NO_PRECISE_DIAGNOSIS, out),
                Err(e) => return refuse(key_error_word(e), out),
            }
        }
        let shown = Some(&shown[..n]);
        let response = DynamicAuthentication {
            witness: shown.filter(|_| sent == Sent::Witness),
            challenge: shown.filter(|_| sent == Sent::Challenge),
            ..DynamicAuthentication::default()
        };
        // The computed buffer is large enough, so the error cannot happen.
        let Ok(total) = response.write(&mut self.computed) else {
            return refuse(word::NO_PRECISE_DIAGNOSIS, out);
        };
        self.state.exchange = Some(Exchange {
            channel: self.state.channel,
            algorithm,
            sent,
            value,
        });
        wipe(&mut value);
        self.send_computed(total, cmd.le, out)
    }

    /// Appendix A.1: the card decrypts the response and compares it with the challenge it sent.
    fn check_response(
        &mut self,
        awaited: Option<Exchange>,
        response: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let not_satisfied = StatusWord(PivStatus::SECURITY_STATUS_NOT_SATISFIED.0);
        // Only an answer to a challenge: an encrypted witness, sent back as it came, would decrypt to the
        // value the card remembers.
        let Some(exchange) = awaited.filter(|e| e.sent == Sent::Challenge) else {
            return refuse(not_satisfied, out);
        };
        let n = response.len();
        let mut decrypted = [0; MAX_BLOCK_LEN];
        let answer = self.backend.decrypt_block(
            KeyRef::ADMIN,
            exchange.algorithm,
            response,
            &mut decrypted[..n],
        );
        let right = equal(&decrypted[..n], &exchange.value[..n]);
        wipe(&mut decrypted);
        match answer {
            Err(e) => refuse(key_error_word(e), out),
            Ok(len) if len != n => refuse(word::NO_PRECISE_DIAGNOSIS, out),
            Ok(_) if !right => refuse(not_satisfied, out),
            Ok(_) => {
                self.set_admin_authenticated(true);
                refuse(StatusWord::SUCCESS, out)
            }
        }
    }

    /// Appendix A.2: the card compares the witness, and only then encrypts the administrator's challenge.
    fn check_witness(
        &mut self,
        cmd: &Command<'_>,
        awaited: Option<Exchange>,
        witness: &[u8],
        challenge: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let not_satisfied = StatusWord(PivStatus::SECURITY_STATUS_NOT_SATISFIED.0);
        let n = witness.len();
        let Some(exchange) = awaited.filter(|e| e.sent == Sent::Witness) else {
            return refuse(not_satisfied, out);
        };
        if !equal(witness, &exchange.value[..n]) {
            return refuse(not_satisfied, out);
        }
        check_room(cmd.le, out)?;
        let mut encrypted = [0; MAX_BLOCK_LEN];
        match self.backend.encrypt_block(
            KeyRef::ADMIN,
            exchange.algorithm,
            challenge,
            &mut encrypted[..n],
        ) {
            Ok(len) if len == n => {}
            Ok(_) => return refuse(word::NO_PRECISE_DIAGNOSIS, out),
            Err(e) => return refuse(key_error_word(e), out),
        }
        let response = DynamicAuthentication {
            response: Some(&encrypted[..n]),
            ..DynamicAuthentication::default()
        };
        let Ok(total) = response.write(&mut self.computed) else {
            return refuse(word::NO_PRECISE_DIAGNOSIS, out);
        };
        self.set_admin_authenticated(true);
        self.send_computed(total, cmd.le, out)
    }
}
