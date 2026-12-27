//! GENERAL AUTHENTICATE and GENERATE ASYMMETRIC KEY PAIR, with command chaining.

use apdu_core::{Command, Error, StatusWord, is_chaining, tlv_objects};
use piv_model::{
    Access, AlgorithmId, Era, Family, KeyKind, KeyRef, MechanismId, StatusWord as PivStatus,
};

use crate::applet::{PivApplet, refuse, word};
use crate::backend::{KeyBackend, KeyError};
use crate::pending::{MAX_RESPONSE_DATA_LEN, Pending};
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
}

impl<B: KeyBackend> PivApplet<'_, B> {
    /// A command that may be chained: collects the links, and runs the command when the last one arrives.
    /// `chain` is what was collected before this command; every path that does not store it again has
    /// discarded it, which is the roll-back of SP 800-73-5 Part 2 §3.2.4.
    pub(crate) fn chained(
        &mut self,
        cmd: &Command<'_>,
        command: piv_model::Command,
        chain: Option<Chain>,
        pin_fresh: bool,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if !self.state.context().selected {
            // As VERIFY: no source read gives a word.
            return refuse(StatusWord(PivStatus::FUNCTION_NOT_SUPPORTED.0), out);
        }
        if chain.is_some_and(|c| (c.ins, c.p1, c.p2) != (cmd.ins, cmd.p1, cmd.p2)) {
            return refuse(StatusWord(PivStatus::INCORRECT_P1_P2.0), out);
        }
        let held = chain.map_or(0, |c| c.len);
        let more = is_chaining(cmd.cla);
        if cmd.data.is_empty() && (more || chain.is_some()) {
            // A link that carries nothing would let a chain, and with it a VERIFY for a "PIN Always" key,
            // go on for ever. ISO/IEC 7816-4:2005 §5.1.1.1 gives chaining for a data string too long for
            // one command and asks no card to take an empty link.
            return refuse(StatusWord(PivStatus::INCORRECT_COMMAND_DATA.0), out);
        }
        let data = if more || chain.is_some() {
            let Some(to) = self.chain_data.get_mut(held..held + cmd.data.len()) else {
                return refuse(StatusWord(PivStatus::INCORRECT_COMMAND_DATA.0), out);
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
                return refuse(StatusWord::SUCCESS, out);
            }
            Some(len)
        } else {
            None
        };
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
        let (Some(algorithm), Some(key)) = (AlgorithmId::from_byte(cmd.p1), KeyRef::new(cmd.p2))
        else {
            return refuse(incorrect_p1_p2, out);
        };
        match key.kind() {
            // The administrator protocols of Appendix A.1 and A.2 are symmetric, and the backend has no
            // symmetric operation.
            KeyKind::Administration => return refuse(not_built, out),
            // §3.2.4: with key reference `04` any algorithm but `27` and `2E` SHALL be `6A 86`. The key
            // establishment of §4 is not built.
            KeyKind::SecureMessaging => {
                let suite = algorithm.family() == Family::SecureMessagingSuite;
                return refuse(if suite { not_built } else { incorrect_p1_p2 }, out);
            }
            _ => {}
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
        let Some((tag, value)) = authentication_request(data) else {
            return refuse(incorrect_data, out);
        };
        let establishment = matches!(
            key.kind(),
            KeyKind::KeyManagement | KeyKind::RetiredKeyManagement
        );
        let exchange = tag == 0x85;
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
                let mut response = Writer::new(&mut self.computed);
                response.header(&[0x7C], tlv_len(1, len));
                response.header(&[0x82], len);
                response.put(&result[..len]);
                Ok(response.len)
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
    /// may (§3, Table 2), and this applet has no way to authenticate one: the command is always refused
    /// with `69 82` outside this crate's unit tests.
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
        // Table 12: `7F49` around `81` and `82` (RSA) or `86` (ECC).
        let mut response = Writer::new(&mut self.computed);
        if algorithm.rsa_modulus_len().is_some() {
            let inner = tlv_len(1, len) + tlv_len(1, EXPONENT_65537.len());
            response.header(&[0x7F, 0x49], inner);
            response.header(&[0x81], len);
            response.put(&public[..len]);
            response.header(&[0x82], EXPONENT_65537.len());
            response.put(&EXPONENT_65537);
        } else {
            response.header(&[0x7F, 0x49], tlv_len(1, len));
            response.header(&[0x86], len);
            response.put(&public[..len]);
        }
        let total = response.len;
        self.send_computed(total, cmd.le, out)
    }

    /// Sends the first `total` bytes of the computed response, whole or with `61 xx`. A short Le is not
    /// answered `6C xx`: the operation is done and is not to be repeated.
    fn send_computed(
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
fn check_room(le: Option<u32>, out: &[u8]) -> Result<(), Error> {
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
fn key_error_word(error: KeyError) -> StatusWord {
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
/// in either order: the tag and value of the latter. Witness (`80`), requests for a challenge and anything
/// else are not built.
///
/// SP 800-73-5 Part 2 §3.2.4, Table 7 and Appendix A.4 and A.5.
fn authentication_request(data: &[u8]) -> Option<(u32, &[u8])> {
    let template = only_object(data, 0x7C)?;
    let mut response_asked = false;
    let mut request = None;
    for object in tlv_objects(template) {
        let object = object.ok()?;
        match object.tag {
            0x82 if object.value.is_empty() && !response_asked => response_asked = true,
            0x81 | 0x85 if !object.value.is_empty() && request.is_none() => {
                request = Some((object.tag, object.value));
            }
            _ => return None,
        }
    }
    request.filter(|_| response_asked)
}

/// The mechanism in a data field that is one `AC` holding `80` with one byte and, for RSA only, an
/// optional `81` that must be 65537.
///
/// SP 800-73-5 Part 2 §3.3.2, Table 11; Part 1 §5.3, Table 6; SP 800-78-5 §3.1 (the exponent).
fn generation_mechanism(data: &[u8]) -> Option<MechanismId> {
    let template = only_object(data, 0xAC)?;
    let mut mechanism = None;
    let mut exponent = None;
    for object in tlv_objects(template) {
        let object = object.ok()?;
        match (object.tag, object.value) {
            (0x80, &[id]) if mechanism.is_none() => mechanism = Some(MechanismId::from_byte(id)?),
            (0x81, value) if exponent.is_none() => exponent = Some(value),
            _ => return None,
        }
    }
    let mechanism = mechanism?;
    match exponent {
        Some(e) if !mechanism.takes_exponent() || e != EXPONENT_65537 => None,
        _ => Some(mechanism),
    }
}

/// The value of the single template `tag` that `data` holds. Padding bytes `00` and `FF` may surround the
/// template but not lie inside it.
///
/// ISO/IEC 7816-4:2005 §5.2.2.1: `00` "may be present before, between or after data objects" and "is prohibited
/// within value fields of constructed data objects"; `FF` likewise unless the card declares otherwise, which
/// this one does not.
fn only_object(data: &[u8], tag: u32) -> Option<&[u8]> {
    let mut objects = tlv_objects(data);
    let first = objects.next()?.ok()?;
    (first.tag == tag && objects.next().is_none() && is_unpadded(first.value))
        .then_some(first.value)
}

/// Whether `value` is data objects back to back: none fails to parse and no byte lies before, between or
/// after them. The reader skips padding, so where each object ends is compared with where the next starts.
fn is_unpadded(value: &[u8]) -> bool {
    let mut next = 0;
    for object in tlv_objects(value) {
        let Ok(object) = object else {
            return false;
        };
        if matches!(value.get(next), Some(0x00 | 0xFF)) {
            return false;
        }
        next = object.value.as_ptr_range().end as usize - value.as_ptr() as usize;
    }
    next == value.len()
}

/// The length of a data object with a tag of `tag_len` bytes and a value of `len` bytes.
const fn tlv_len(tag_len: usize, len: usize) -> usize {
    tag_len + length_field_len(len) + len
}

/// ITU-T X.690 (02/2021) §8.1.3.3 to §8.1.3.5.
const fn length_field_len(len: usize) -> usize {
    match len {
        0..=0x7F => 1,
        0x80..=0xFF => 2,
        _ => 3,
    }
}

/// Builds a BER-TLV response in the computed buffer, which [`MAX_COMPUTED_LEN`] makes large enough for every
/// template of this module.
struct Writer<'b> {
    to: &'b mut [u8; MAX_COMPUTED_LEN],
    len: usize,
}

impl<'b> Writer<'b> {
    fn new(to: &'b mut [u8; MAX_COMPUTED_LEN]) -> Self {
        Self { to, len: 0 }
    }

    fn put(&mut self, bytes: &[u8]) {
        self.to[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    fn header(&mut self, tag: &[u8], len: usize) {
        self.put(tag);
        let [.., high, low] = len.to_be_bytes();
        match length_field_len(len) {
            1 => self.put(&[low]),
            2 => self.put(&[0x81, low]),
            _ => self.put(&[0x82, high, low]),
        }
    }
}

#[cfg(test)]
mod tests;
