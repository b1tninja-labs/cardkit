//! GENERAL AUTHENTICATE with the asymmetric keys and GENERATE ASYMMETRIC KEY PAIR, and command chaining for
//! them and PUT DATA.

use apdu_core::{Command, Error, StatusWord, is_chaining};
use piv_model::{
    Access, AlgorithmId, ControlReference, DynamicAuthentication, Era, Family, KeyKind, KeyRef,
    MechanismId, PublicKey, StatusWord as PivStatus, header,
};

use crate::admin::Exchange;
use crate::applet::{PivApplet, refuse, word};
use crate::backend::{KeyBackend, KeyError};
use crate::pending::{MAX_RESPONSE_DATA_LEN, Pending};
use crate::store::ObjectStore;
use crate::wipe::wipe;

/// The most command data a chain may carry, all links together. The longest this applet accepts is a
/// GENERAL AUTHENTICATE template around a 384-byte RSA 3072 block, 394 bytes; the rest is room for longer BER
/// length forms.
///
/// SP 800-73-5 Part 2 §3.2.4 (chaining for long command data fields).
pub const MAX_CHAINED_DATA_LEN: usize = 512;

/// The room for a response computed on the card: the longest is the `7F49` template of an RSA 3072 public key,
/// 398 bytes.
pub(crate) const MAX_COMPUTED_LEN: usize = 400;

/// The longest result a backend is asked for: an RSA 3072 block.
const MAX_KEY_OUTPUT_LEN: usize = 384;

/// The public exponent 65537, the only one SP 800-78-5 §3.1 allows.
const EXPONENT_65537: [u8; 3] = [0x01, 0x00, 0x01];

/// The identity of a chain that has not ended: the bytes received are in the applet's chain buffer.
///
/// ISO/IEC 7816-4:2005 §5.1.1.1.
#[derive(Clone, Copy)]
pub(crate) struct Chain {
    channel: u8,
    ins: u8,
    p1: u8,
    p2: u8,
    len: usize,
}

impl Chain {
    /// The logical channel the chain is on.
    pub(crate) const fn channel(&self) -> u8 {
        self.channel
    }

    /// Whether the data is in the store's buffer, not the applet's.
    pub(crate) const fn is_put_data(&self) -> bool {
        self.ins == header::INS_PUT_DATA
    }
}

impl<B: KeyBackend, S: ObjectStore> PivApplet<'_, B, S> {
    /// A command that may be chained: collects the links, and runs the command when the last one arrives.
    /// `chain` is what was collected before this command; every path that does not store it again has
    /// discarded it, which is the roll-back of SP 800-73-5 Part 2 §3.2.4.
    pub(crate) fn chained(
        &mut self,
        cmd: &Command<'_>,
        command: piv_model::Command,
        chain: Option<Chain>,
        pin_fresh: bool,
        exchange: Option<Exchange>,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if !self.state.context().selected {
            // As VERIFY: no source read gives a word.
            return refuse(StatusWord(PivStatus::FUNCTION_NOT_SUPPORTED.0), out);
        }
        if chain.is_some_and(|c| (c.ins, c.p1, c.p2) != (cmd.ins, cmd.p1, cmd.p2)) {
            return refuse(StatusWord(PivStatus::INCORRECT_P1_P2.0), out);
        }
        let put = command == piv_model::Command::PutData;
        if put {
            // Checked at every link, so that nothing is collected for one who may not write.
            if !self.state.context().security.admin_authenticated {
                return refuse(StatusWord(PivStatus::SECURITY_STATUS_NOT_SATISFIED.0), out);
            }
            if self.store.staging().is_empty() {
                return refuse(StatusWord(PivStatus::FUNCTION_NOT_SUPPORTED.0), out);
            }
            if (cmd.p1, cmd.p2) != (header::DATA_P1, header::DATA_P2) {
                return refuse(StatusWord(PivStatus::INCORRECT_P1_P2.0), out);
            }
        }
        let held = chain.map_or(0, |c| c.len);
        let more = is_chaining(cmd.cla);
        if cmd.data.is_empty() && (more || chain.is_some()) {
            // A link that carries nothing would let a chain, and with it a VERIFY for a "PIN Always" key,
            // go on for ever. ISO/IEC 7816-4:2005 §5.1.1.1 gives chaining for a data string too long for
            // one command and asks no card to take an empty link.
            return refuse(StatusWord(PivStatus::INCORRECT_COMMAND_DATA.0), out);
        }
        // PUT DATA is collected in the store's buffer, one command or many; the others only when chained.
        let data = if put || more || chain.is_some() {
            // Asked before the buffer is written: a call that fails puts the state back, with it the chain of
            // another channel, and that chain's data has to be as it was. It is also the room for the answer
            // of a PUT DATA, whose commit cannot be undone.
            if out.len() < 2 {
                return Err(Error::BufferTooSmall {
                    needed: 2,
                    available: out.len(),
                });
            }
            let (buffer, too_long) = if put {
                self.staged = true;
                (self.store.staging(), PivStatus::NOT_ENOUGH_MEMORY)
            } else {
                (&mut self.chain_data[..], PivStatus::INCORRECT_COMMAND_DATA)
            };
            let Some(to) = buffer.get_mut(held..held + cmd.data.len()) else {
                return refuse(StatusWord(too_long.0), out);
            };
            to.copy_from_slice(cmd.data);
            let len = held + cmd.data.len();
            if more {
                self.state.chain = Some(Chain {
                    channel: self.state.channel,
                    ins: cmd.ins,
                    p1: cmd.p1,
                    p2: cmd.p2,
                    len,
                });
                // A link of the chain does not come between VERIFY and the operation.
                self.state.fresh = pin_fresh.then_some(self.state.channel);
                // Nor is it another command to an authentication begun: only a chain that ends as GENERAL
                // AUTHENTICATE with `9B` can answer it, and every other end discards it.
                self.state.exchange = exchange;
                return refuse(StatusWord::SUCCESS, out);
            }
            Some(len)
        } else {
            None
        };
        if put {
            return self.put_data(data.unwrap_or(0), out);
        }
        // A copy, so that the data does not borrow the applet while the backend runs.
        let chained_data;
        let data = match data {
            Some(len) => {
                chained_data = self.chain_data;
                &chained_data[..len]
            }
            None => cmd.data,
        };
        if command == piv_model::Command::GeneralAuthenticate {
            if cmd.p2 == KeyRef::ADMIN.value() {
                return self.authenticate_administrator(cmd, data, exchange, out);
            }
            self.general_authenticate(cmd, data, pin_fresh, out)
        } else {
            self.generate_key_pair(cmd, data, out)
        }
    }

    /// Whether the security status satisfies the contact rule of a key. `pin_fresh`: a successful VERIFY with
    /// no other command since, which is what this crate takes "PIN Always" to ask.
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 5 and §3.2.1 ("every time immediately before a digital signature key
    /// operation").
    fn may_use(&self, rule: Access, pin_fresh: bool) -> bool {
        let pin_verified = self.state.context().security.pin_verified;
        match rule {
            Access::Always => true,
            Access::PinOrOcc => pin_verified,
            Access::PinAlwaysOrOccAlways => pin_verified && pin_fresh,
            _ => false,
        }
    }

    /// GENERAL AUTHENTICATE, SP 800-73-5 Part 2 §3.2.4, for the asymmetric keys: the template `7C` with an
    /// empty response tag `82` and either a challenge `81` or an exponentiation `85`.
    fn general_authenticate(
        &mut self,
        cmd: &Command<'_>,
        data: &[u8],
        pin_fresh: bool,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let incorrect_p1_p2 = StatusWord(PivStatus::INCORRECT_P1_P2.0);
        let not_built = StatusWord(PivStatus::FUNCTION_NOT_SUPPORTED.0);
        let incorrect_data = StatusWord(PivStatus::INCORRECT_COMMAND_DATA.0);
        // SP 800-85A-4 AS05.36: an invalid algorithm reference (P1) or key reference (P2) is `6A 86`.
        let (Some(algorithm), Some(key)) = (AlgorithmId::from_byte(cmd.p1), KeyRef::new(cmd.p2))
        else {
            return refuse(incorrect_p1_p2, out);
        };
        // §3.2.4: with key reference `04` any algorithm but `27` and `2E` SHALL be `6A 86`. The key
        // establishment of §4 is not built. (`9B` is taken before this, in `admin.rs`.)
        if key.kind() == KeyKind::SecureMessaging {
            let suite = algorithm.family() == Family::SecureMessagingSuite;
            return refuse(if suite { not_built } else { incorrect_p1_p2 }, out);
        }
        if !self.may_use(key.security_condition().0, pin_fresh) {
            return refuse(StatusWord(PivStatus::SECURITY_STATUS_NOT_SATISFIED.0), out);
        }
        // SP 800-78-5 §6.3, Table 10. The applet has no clock: it takes the column "through 2030".
        if !matches!(algorithm.family(), Family::Rsa | Family::Ecc)
            || !algorithm.allowed_for(key, Era::Through2030)
        {
            return refuse(incorrect_p1_p2, out);
        }
        let Some((exchange, value)) = authentication_request(data) else {
            return refuse(incorrect_data, out);
        };
        let establishment = matches!(
            key.kind(),
            KeyKind::KeyManagement | KeyKind::RetiredKeyManagement
        );
        let (expected, is_signature) = match (algorithm.rsa_modulus_len(), exchange) {
            // The RSA private-key operation: authentication, signature or key transport.
            (Some(modulus), false) if value.len() == modulus => (Some(modulus), true),
            // ECDH: key management keys only ("Exponentiation SHALL NOT be allowed on keys 9A, 9C,
            // and 9E").
            (None, true)
                if establishment
                    && algorithm.ec_point_len() == Some(value.len())
                    && value.first() == Some(&0x04) =>
            {
                (algorithm.ec_coordinate_len(), false)
            }
            // ECDSA of a hash no longer than a coordinate, never with a key management key.
            (None, false)
                if !establishment
                    && algorithm
                        .ec_coordinate_len()
                        .is_some_and(|n| value.len() <= n) =>
            {
                (None, true)
            }
            _ => return refuse(incorrect_data, out),
        };
        check_room(cmd.le, out)?;
        let mut result = [0; MAX_KEY_OUTPUT_LEN];
        let room = expected
            .or_else(|| algorithm.ec_coordinate_len().map(max_ecdsa_signature_len))
            .unwrap_or(0);
        let answer = if is_signature {
            self.backend
                .sign(key, algorithm, value, &mut result[..room])
        } else {
            self.backend
                .agree(key, algorithm, value, &mut result[..room])
        };
        let built = match answer {
            Err(e) => Err(key_error_word(e)),
            Ok(len) if len == 0 || len > room || expected.is_some_and(|n| n != len) => {
                Err(word::NO_PRECISE_DIAGNOSIS)
            }
            Ok(len) => {
                // SP 800-73-5 Part 2 §3.2.4, Table 7: `7C` holding the response `82`. The computed buffer is
                // large enough, so the error cannot happen.
                let response = DynamicAuthentication {
                    response: Some(&result[..len]),
                    ..DynamicAuthentication::default()
                };
                response
                    .write(&mut self.computed)
                    .map_err(|_| word::NO_PRECISE_DIAGNOSIS)
            }
        };
        // Here for every outcome: a backend may have written and then failed.
        wipe(&mut result);
        match built {
            Ok(total) => self.send_computed(total, cmd.le, out),
            Err(status) => refuse(status, out),
        }
    }

    /// GENERATE ASYMMETRIC KEY PAIR, SP 800-73-5 Part 2 §3.3.2. Only the PIV Card Application Administrator
    /// may (§3, Table 2).
    fn generate_key_pair(
        &mut self,
        cmd: &Command<'_>,
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if !self.state.context().security.admin_authenticated {
            return refuse(StatusWord(PivStatus::SECURITY_STATUS_NOT_SATISFIED.0), out);
        }
        let key = KeyRef::new(cmd.p2).filter(|k| k.generatable());
        let (0x00, Some(key)) = (cmd.p1, key) else {
            return refuse(StatusWord(PivStatus::INCORRECT_P1_P2.0), out);
        };
        if key.kind() == KeyKind::SecureMessaging {
            // Secure messaging is not built, and Table 10 lists only the cipher suites for `04`.
            return refuse(StatusWord(PivStatus::FUNCTION_NOT_SUPPORTED.0), out);
        }
        let mut plain = [0; MAX_PLAIN_TEMPLATE_LEN];
        let data = match self.yubikey {
            Some(_) => without_policies(data, key, &mut plain).unwrap_or(data),
            None => data,
        };
        let Some(mechanism) = generation_mechanism(data) else {
            return refuse(StatusWord(PivStatus::INCORRECT_COMMAND_DATA.0), out);
        };
        let algorithm = mechanism.algorithm();
        check_room(cmd.le, out)?;
        let mut public = [0; MAX_KEY_OUTPUT_LEN];
        let expected = algorithm
            .rsa_modulus_len()
            .or(algorithm.ec_point_len())
            .unwrap_or(0);
        let len = match self
            .backend
            .generate(key, mechanism, &mut public[..expected])
        {
            Ok(len) => len,
            Err(e) => return refuse(key_error_word(e), out),
        };
        if len != expected {
            return refuse(word::NO_PRECISE_DIAGNOSIS, out);
        }
        // SP 800-73-5 Part 2 §3.3.2, Tables 12 and 13. The backend's length was checked above and the computed
        // buffer is large enough, so the error cannot happen.
        let public = &public[..len];
        let response = if algorithm.rsa_modulus_len().is_some() {
            PublicKey::Rsa {
                modulus: public,
                exponent: &EXPONENT_65537,
            }
        } else {
            PublicKey::Ecc { point: public }
        };
        let Ok(total) = response.write(&mut self.computed) else {
            return refuse(word::NO_PRECISE_DIAGNOSIS, out);
        };
        self.send_computed(total, cmd.le, out)
    }

    /// Sends the first `total` bytes of the computed response, whole or with `61 xx`. A short Le is not
    /// answered `6C xx`: the operation is done and is not to be repeated.
    pub(crate) fn send_computed(
        &mut self,
        total: usize,
        le: Option<u32>,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut pending = Pending::computed(total);
        let ne = le.map_or(MAX_RESPONSE_DATA_LEN, |le| le as usize);
        let len = pending.send(ne, &self.computed, out)?;
        self.state.pending = (pending.remaining() > 0).then_some((self.state.channel, pending));
        Ok(len)
    }
}

/// Refuses a buffer too small for the longest first response before the key is used, so that an operation is
/// never done and then lost.
pub(crate) fn check_room(le: Option<u32>, out: &[u8]) -> Result<(), Error> {
    let needed = le.map_or(MAX_RESPONSE_DATA_LEN, |le| {
        (le as usize).min(MAX_RESPONSE_DATA_LEN)
    }) + 2;
    if out.len() < needed {
        return Err(Error::BufferTooSmall {
            needed,
            available: out.len(),
        });
    }
    Ok(())
}

/// SP 800-73-5 Part 2 §3.2.4 and §3.3.2 give no word for most of these; see the ROADMAP.
pub(crate) fn key_error_word(error: KeyError) -> StatusWord {
    match error {
        KeyError::NoKey | KeyError::Algorithm => StatusWord(PivStatus::INCORRECT_P1_P2.0),
        KeyError::Unsupported => StatusWord(PivStatus::FUNCTION_NOT_SUPPORTED.0),
        KeyError::InvalidInput => StatusWord(PivStatus::INCORRECT_COMMAND_DATA.0),
        KeyError::Failed => word::NO_PRECISE_DIAGNOSIS,
    }
}

/// The longest DER `Ecdsa-Sig-Value` of a curve with coordinates of `n` bytes: a sequence of two integers,
/// each with its two-byte header and a leading `00`. 72 for P-256, 104 for P-384; both sequence lengths take
/// one byte (ITU-T X.690 (02/2021) §8.1.3.4).
///
/// SP 800-73-5 Part 2 Appendix A.4.2 (the structure).
const fn max_ecdsa_signature_len(n: usize) -> usize {
    2 + 2 * (2 + 1 + n)
}

/// The request in a data field that is one `7C` holding an empty `82` and one non-empty `81` or `85`,
/// in either order: whether it is the exponentiation `85`, and its value. Witness (`80`), requests for a
/// challenge and anything else are not built.
///
/// The template is read by [`DynamicAuthentication::parse`]; which objects it may hold is decided here.
///
/// SP 800-73-5 Part 2 §3.2.4, Table 7 and Appendix A.4 and A.5.
fn authentication_request(data: &[u8]) -> Option<(bool, &[u8])> {
    let DynamicAuthentication {
        witness: None,
        challenge,
        response: Some([]),
        exponentiation,
    } = DynamicAuthentication::parse(data).ok()?
    else {
        return None;
    };
    match (challenge, exponentiation) {
        (Some(value), None) if !value.is_empty() => Some((false, value)),
        (None, Some(value)) if !value.is_empty() => Some((true, value)),
        _ => None,
    }
}

/// The mechanism in a data field that is one `AC` holding `80` with one byte and, for RSA only, an
/// optional `81` that must be 65537. The template is read by [`ControlReference::parse`], which does not check
/// the exponent's value.
///
/// SP 800-73-5 Part 2 §3.3.2, Table 11; Part 1 §5.3, Table 6; SP 800-78-5 §3.1 (the exponent).
fn generation_mechanism(data: &[u8]) -> Option<MechanismId> {
    let template = ControlReference::parse(data).ok()?;
    template
        .parameter
        .is_none_or(|exponent| exponent == EXPONENT_65537)
        .then_some(template.mechanism)
}

/// Room for an `AC` template with its policies taken out: a mechanism, and an exponent of three bytes.
const MAX_PLAIN_TEMPLATE_LEN: usize = 16;

/// The `AC` template of `data` without Yubico's PIN policy (`AA`) and touch policy (`AB`), if every policy in
/// it says what the applet enforces for `key`. `None` otherwise, or for a template that is not in the short
/// form clients send; `data` is then read as it is, so that a policy stays `6A 80`.
///
/// Not from SP 800-73-5: Yubico, the APDU page for generating a key pair; what is enforced is Part 1 §5.1,
/// Table 5.
fn without_policies<'b>(data: &[u8], key: KeyRef, plain: &'b mut [u8]) -> Option<&'b [u8]> {
    let [0xAC, len, objects @ ..] = data else {
        return None;
    };
    if usize::from(*len) != objects.len() || *len > 0x7F {
        return None;
    }
    let pin = match key.security_condition().0 {
        Access::Always => 0x01,
        Access::PinOrOcc => 0x02,
        Access::PinAlwaysOrOccAlways => 0x03,
        _ => return None,
    };
    let (mut rest, mut at, mut seen_pin, mut seen_touch) = (objects, 2, false, false);
    while let [tag, len, tail @ ..] = rest {
        let (value, next) = tail.split_at_checked(usize::from(*len))?;
        match *tag {
            0xAA if !seen_pin && value == [pin] => seen_pin = true,
            0xAB if !seen_touch && value == [0x01] => seen_touch = true,
            0xAA | 0xAB => return None,
            _ => {
                let object = &rest[..rest.len() - next.len()];
                plain
                    .get_mut(at..at + object.len())?
                    .copy_from_slice(object);
                at += object.len();
            }
        }
        rest = next;
    }
    if !rest.is_empty() {
        return None;
    }
    plain[0] = 0xAC;
    plain[1] = u8::try_from(at - 2).ok()?;
    Some(&plain[..at])
}

#[cfg(test)]
mod tests;
