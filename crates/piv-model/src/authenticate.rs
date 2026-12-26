//! The dynamic authentication template of GENERAL AUTHENTICATE, in commands and in responses.
//!
//! SP 800-73-5 Part 2 §3.2.4, Table 7; Appendix A.1 to A.5 (the exchanges).

use crate::tag;
use crate::tlv::{self, BuildError, TemplateError, Writer};

const TEMPLATE: u16 = tag::DYN_AUTH_TEMPLATE as u16;
const WITNESS: u16 = tag::WITNESS as u16;
const CHALLENGE: u16 = tag::CHALLENGE as u16;
const RESPONSE: u16 = tag::RESPONSE as u16;
const EXPONENTIATION: u16 = tag::EXPONENTIATION as u16;

/// The dynamic authentication template, tag `7C`.
///
/// `None` is an absent data object. `Some` of an empty slice is the empty data object, which in a command
/// asks the card to return that object with content (§3.2.4). Which objects a given protocol needs, their
/// lengths and which key allows `85` are not checked here.
///
/// SP 800-73-5 Part 2 §3.2.4, Table 7.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct DynamicAuthentication<'a> {
    /// `80`: Witness, encrypted data that the card decrypts.
    pub witness: Option<&'a [u8]>,
    /// `81`: Challenge, clear data that the card encrypts or signs.
    pub challenge: Option<&'a [u8]>,
    /// `82`: Response, the decrypted witness or the encrypted or signed challenge.
    pub response: Option<&'a [u8]>,
    /// `85`: Exponentiation, the ECDH parameter.
    pub exponentiation: Option<&'a [u8]>,
}

impl<'a> DynamicAuthentication<'a> {
    /// Reads a command data field (reassembled, if it was chained) or a response data field without the
    /// status word. Some steps answer with no data at all (Appendix A.1): that is not a template, and the
    /// caller tests for it.
    ///
    /// Crate policy: the objects may come in any order, an object Table 7 does not list or a repeated one
    /// is refused, and a template with no object is read.
    ///
    /// SP 800-73-5 Part 2 §3.2.4, Table 7.
    ///
    /// # Errors
    ///
    /// [`TemplateError`] if `data` is not exactly one such `7C` template.
    pub fn parse(data: &'a [u8]) -> Result<Self, TemplateError> {
        let mut rest = tlv::only(data, TEMPLATE)?;
        let mut read = Self::default();
        while !rest.is_empty() {
            let (tag, value, tail) = tlv::next(rest)?;
            rest = tail;
            let slot = match tag {
                WITNESS => &mut read.witness,
                CHALLENGE => &mut read.challenge,
                RESPONSE => &mut read.response,
                EXPONENTIATION => &mut read.exponentiation,
                _ => return Err(TemplateError::UnknownTag(tag)),
            };
            tlv::once(slot, tag, value)?;
        }
        Ok(read)
    }

    /// Writes the template and returns its length.
    ///
    /// The order is the one the worked examples of Appendix A use, which Table 7 does not require: with a
    /// witness `80 81 82 85`, without one `82 81 85`.
    ///
    /// SP 800-73-5 Part 2 §3.2.4, Table 7; Appendix A.1 to A.5.
    ///
    /// # Errors
    ///
    /// [`BuildError`] if `out` is too short or a value too long; nothing is written then.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, BuildError> {
        let witness = (WITNESS, self.witness);
        let challenge = (CHALLENGE, self.challenge);
        let response = (RESPONSE, self.response);
        let exponentiation = (EXPONENTIATION, self.exponentiation);
        let objects = if self.witness.is_some() {
            [witness, challenge, response, exponentiation]
        } else {
            [response, challenge, exponentiation, witness]
        };
        let mut inner = 0;
        for (tag, value) in objects {
            if let Some(value) = value {
                inner += tlv::size(tag, value.len())?;
            }
        }
        let (mut to, len) = Writer::template(out, TEMPLATE, inner)?;
        for (tag, value) in objects {
            if let Some(value) = value {
                to.object(tag, value);
            }
        }
        Ok(len)
    }
}
