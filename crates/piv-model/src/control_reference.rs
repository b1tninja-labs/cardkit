//! The control reference template that is the command data of GENERATE ASYMMETRIC KEY PAIR.
//!
//! SP 800-73-5 Part 2 §3.3.2, Table 11; Part 1 §5.3, Table 6.

use crate::MechanismId;
use crate::tag;
use crate::tlv::{self, BuildError, TemplateError, Writer};

const TEMPLATE: u32 = tag::ALGORITHM_TEMPLATE as u32;
const MECHANISM: u32 = tag::MECHANISM_IDENTIFIER as u32;
const PARAMETER: u32 = tag::MECHANISM_PARAMETER as u32;

/// The control reference template in tag `AC`: which key pair to generate.
///
/// The same tag `AC` in the answer to SELECT is a different template: see [`crate::ApplicationProperties`].
///
/// SP 800-73-5 Part 2 §3.3.2, Table 11.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ControlReference<'a> {
    /// `80`: the cryptographic mechanism identifier (mandatory).
    pub mechanism: MechanismId,
    /// `81`: the parameter (conditional). For an RSA mechanism, the public exponent encoded big-endian
    /// (Part 1 §5.3, Table 6); the ECC mechanisms take none. The exponent's value is not checked here:
    /// SP 800-78-5 §3.1 has PIV keys generated with 65537, and [`crate::rsa_exponent_in_range`] tests the
    /// wider range that applications process.
    pub parameter: Option<&'a [u8]>,
}

impl<'a> ControlReference<'a> {
    /// Reads the command data field (reassembled, if it was chained).
    ///
    /// Crate policy: the objects may come in either order; an object Table 11 does not list, or a repeated
    /// one, is refused, and so is a `81` that is empty or goes with an ECC mechanism.
    ///
    /// SP 800-73-5 Part 2 §3.3.2, Table 11; Part 1 §5.3, Table 6.
    ///
    /// # Errors
    ///
    /// [`TemplateError`] if `data` is not exactly one such `AC` template.
    pub fn parse(data: &'a [u8]) -> Result<Self, TemplateError> {
        let mut rest = tlv::only(data, TEMPLATE)?;
        let (mut mechanism, mut parameter) = (None, None);
        while !rest.is_empty() {
            let (tag, value, tail) = tlv::next(rest)?;
            rest = tail;
            match tag {
                MECHANISM => {
                    let known = match value {
                        &[id] => MechanismId::from_byte(id),
                        _ => None,
                    };
                    let known = known.ok_or(TemplateError::BadValue(tag))?;
                    tlv::once(&mut mechanism, tag, known)?;
                }
                PARAMETER => tlv::once(&mut parameter, tag, value)?,
                _ => return Err(TemplateError::UnknownTag(tag)),
            }
        }
        let mechanism = mechanism.ok_or(TemplateError::Missing(MECHANISM))?;
        if parameter.is_some_and(|p| p.is_empty() || !mechanism.takes_exponent()) {
            return Err(TemplateError::BadValue(PARAMETER));
        }
        Ok(Self {
            mechanism,
            parameter,
        })
    }

    /// Writes the template, `80` then `81` as Table 11 lists them, and returns its length.
    ///
    /// SP 800-73-5 Part 2 §3.3.2, Table 11.
    ///
    /// # Errors
    ///
    /// [`BuildError`] if `out` is too short, the parameter is too long or empty, or it is given with an ECC
    /// mechanism (which [`Self::parse`] refuses); nothing is written then.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, BuildError> {
        let mechanism = [self.mechanism.byte()];
        let mut inner = tlv::size(MECHANISM, mechanism.len())?;
        if let Some(parameter) = self.parameter {
            if !self.mechanism.takes_exponent() {
                return Err(BuildError::UnexpectedValue);
            }
            if parameter.is_empty() {
                return Err(BuildError::EmptyValue);
            }
            inner += tlv::size(PARAMETER, parameter.len())?;
        }
        let (mut to, len) = Writer::template(out, TEMPLATE, inner)?;
        to.object(MECHANISM, &mechanism);
        if let Some(parameter) = self.parameter {
            to.object(PARAMETER, parameter);
        }
        Ok(len)
    }
}
