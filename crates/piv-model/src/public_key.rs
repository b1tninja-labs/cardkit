//! The public key template that GENERATE ASYMMETRIC KEY PAIR returns.
//!
//! SP 800-73-5 Part 2 §3.3.2, Tables 12 and 13.

use crate::MechanismId;
use crate::tag;
use crate::tlv::{self, BuildError, TemplateError, Writer};

const TEMPLATE: u32 = tag::PUBLIC_KEY_TEMPLATE as u32;
const MODULUS: u32 = tag::RSA_MODULUS as u32;
const EXPONENT: u32 = tag::RSA_PUBLIC_EXPONENT as u32;
const POINT: u32 = tag::EC_POINT as u32;

/// The first byte of an uncompressed point.
///
/// SP 800-73-5 Part 2 §3.3.2, Table 13.
const UNCOMPRESSED_POINT: u8 = 0x04;

/// The public key in tag `7F49`.
///
/// SP 800-73-5 Part 2 §3.3.2, Table 12.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PublicKey<'a> {
    /// An RSA key.
    Rsa {
        /// `81`: the modulus.
        modulus: &'a [u8],
        /// `82`: the public exponent. Its range (SP 800-78-5 §3.1) is not checked.
        exponent: &'a [u8],
    },
    /// An elliptic curve key.
    Ecc {
        /// `86`: the point, `04 || X || Y` (Table 13).
        point: &'a [u8],
    },
}

impl<'a> PublicKey<'a> {
    /// Reads the response data of GENERATE ASYMMETRIC KEY PAIR (all of it, after any GET RESPONSE),
    /// without the status word, for the mechanism the command asked for.
    ///
    /// The modulus must be exactly as long as the mechanism's key, with no leading `00`; the point must be
    /// 65 or 97 bytes and start with `04`. Whether it lies on the curve is not checked. Crate policy: the
    /// objects may come in any order; an object Table 12 does not list for the mechanism, or a repeated one,
    /// is refused.
    ///
    /// SP 800-73-5 Part 2 §3.3.2, Tables 12 and 13; Part 1 §5.3, Table 6.
    ///
    /// # Errors
    ///
    /// [`TemplateError`] if `data` is not exactly the `7F49` template of `mechanism`.
    pub fn parse(mechanism: MechanismId, data: &'a [u8]) -> Result<Self, TemplateError> {
        let algorithm = mechanism.algorithm();
        let modulus_len = algorithm.rsa_modulus_len();
        let mut rest = tlv::only(data, TEMPLATE)?;
        let (mut modulus, mut exponent, mut point) = (None, None, None);
        while !rest.is_empty() {
            let (tag, value, tail) = tlv::next(rest)?;
            rest = tail;
            match tag {
                MODULUS if modulus_len.is_some() => tlv::once(&mut modulus, tag, value)?,
                EXPONENT if modulus_len.is_some() => tlv::once(&mut exponent, tag, value)?,
                POINT if modulus_len.is_none() => tlv::once(&mut point, tag, value)?,
                _ => return Err(TemplateError::UnknownTag(tag)),
            }
        }
        if let Some(len) = modulus_len {
            let modulus = modulus.ok_or(TemplateError::Missing(MODULUS))?;
            let exponent = exponent.ok_or(TemplateError::Missing(EXPONENT))?;
            if modulus.len() != len {
                return Err(TemplateError::BadValue(MODULUS));
            }
            if exponent.is_empty() {
                return Err(TemplateError::BadValue(EXPONENT));
            }
            Ok(Self::Rsa { modulus, exponent })
        } else {
            let point = point.ok_or(TemplateError::Missing(POINT))?;
            if Some(point.len()) != algorithm.ec_point_len()
                || point.first() != Some(&UNCOMPRESSED_POINT)
            {
                return Err(TemplateError::BadValue(POINT));
            }
            Ok(Self::Ecc { point })
        }
    }

    /// Writes the template, objects in the order of Table 12, and returns its length. The values are
    /// written as given: they are not checked against a mechanism, except that an empty one, which [`PublicKey::parse`]
    /// refuses, is not written.
    ///
    /// SP 800-73-5 Part 2 §3.3.2, Tables 12 and 13.
    ///
    /// # Errors
    ///
    /// [`BuildError`] if `out` is too short or a value too long; nothing is written then.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, BuildError> {
        let objects = match *self {
            Self::Rsa { modulus, exponent } => {
                [Some((MODULUS, modulus)), Some((EXPONENT, exponent))]
            }
            Self::Ecc { point } => [Some((POINT, point)), None],
        };
        let mut inner = 0;
        for (tag, value) in objects.into_iter().flatten() {
            if value.is_empty() {
                return Err(BuildError::EmptyValue);
            }
            inner += tlv::size(tag, value.len())?;
        }
        let (mut to, len) = Writer::template(out, TEMPLATE, inner)?;
        for (tag, value) in objects.into_iter().flatten() {
            to.object(tag, value);
        }
        Ok(len)
    }
}
