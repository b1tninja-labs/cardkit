//! The application property template that SELECT returns.
//!
//! SP 800-73-5 Part 2 §3.1.1, Tables 3 to 5. Crate policy: a data object the tables do not list is
//! skipped, at every level of this template, so that an addition by a card does not stop a host from
//! reading the rest; a listed one that appears twice is refused. The order of the objects is not checked.

use crate::tag;
use crate::tlv::{self, BuildError, TemplateError, Writer};
use crate::{AlgorithmId, secure_messaging::CipherSuite};

const AID: u32 = tag::AID as u32;
const AUTHORITY: u32 = tag::COEXISTENT_TAG_ALLOCATION_AUTHORITY as u32;
const LABEL: u32 = tag::APPLICATION_LABEL as u32;
const URL: u32 = tag::URL as u32;
const ALGORITHMS: u32 = tag::ALGORITHM_TEMPLATE as u32;
const ALGORITHM: u32 = tag::MECHANISM_IDENTIFIER as u32;
const OID: u32 = tag::ALGORITHM_OBJECT_IDENTIFIER as u32;
const TEMPLATE: u32 = tag::APT as u32;

/// The value of the `06` element of the algorithm identifier template.
///
/// SP 800-73-5 Part 2 §3.1.1, Table 5: "Its value is set to 0x00".
const OID_VALUE: [u8; 1] = [0x00];

/// The algorithm identifiers of the `AC` template, one `80` element each.
///
/// The bytes are as the card sent them: pass one to [`crate::AlgorithmId::from_byte`]. A value that
/// Table 9 of SP 800-78-5 reserves is kept.
///
/// SP 800-73-5 Part 2 §3.1.1, Table 5.
#[derive(Clone, Copy, Debug)]
pub struct Algorithms<'a>(Source<'a>);

#[derive(Clone, Copy, Debug)]
enum Source<'a> {
    /// The value of a parsed `AC` template, already checked.
    Template(&'a [u8]),
    /// The identifiers given to a builder.
    Identifiers(&'a [u8]),
}

impl<'a> Algorithms<'a> {
    /// The identifiers to write, `None` if there are none: the `80` element is mandatory.
    ///
    /// SP 800-73-5 Part 2 §3.1.1, Table 5.
    #[must_use]
    pub const fn from_ids(ids: &'a [u8]) -> Option<Self> {
        if ids.is_empty() {
            None
        } else {
            Some(Self(Source::Identifiers(ids)))
        }
    }

    /// The identifiers, in the card's order.
    ///
    /// SP 800-73-5 Part 2 §3.1.1, Table 5.
    pub fn ids(self) -> impl Iterator<Item = u8> + 'a {
        let (mut template, mut ids): (&[u8], &[u8]) = match self.0 {
            Source::Template(value) => (value, &[]),
            Source::Identifiers(ids) => (&[], ids),
        };
        core::iter::from_fn(move || {
            if let Some((&id, rest)) = ids.split_first() {
                ids = rest;
                return Some(id);
            }
            loop {
                let (tag, value, rest) = tlv::next(template).ok()?;
                template = rest;
                if let (ALGORITHM, &[id]) = (tag, value) {
                    return Some(id);
                }
            }
        })
    }

    fn parse(value: &'a [u8]) -> Result<Self, TemplateError> {
        let mut rest = value;
        let mut any = false;
        let mut oid = None;
        while !rest.is_empty() {
            let (tag, value, tail) = tlv::next(rest)?;
            rest = tail;
            match tag {
                ALGORITHM if value.len() == 1 => any = true,
                OID if value == OID_VALUE => tlv::once(&mut oid, tag, ())?,
                ALGORITHM | OID => return Err(TemplateError::BadValue(tag)),
                _ => {}
            }
        }
        if !any {
            return Err(TemplateError::Missing(ALGORITHM));
        }
        oid.ok_or(TemplateError::Missing(OID))?;
        Ok(Self(Source::Template(value)))
    }
}

/// Equal when they list the same identifiers in the same order.
impl PartialEq for Algorithms<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.ids().eq(other.ids())
    }
}

impl Eq for Algorithms<'_> {}

/// The application property template, tag `61`: the answer to SELECT of the PIV Card Application.
///
/// The AIDs are returned as sent and not compared with [`crate::PIV_AID`]; what to accept is the host's
/// decision. A template listing both `27` and `2E` is read, so that the rest of the card stays usable:
/// the rule of §3.1.1 is applied by [`ApplicationProperties::secure_messaging_suite`].
///
/// SP 800-73-5 Part 2 §3.1.1, Table 3.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ApplicationProperties<'a> {
    /// `4F`: the application identifier (mandatory).
    pub aid: &'a [u8],
    /// The `4F` inside tag `79`, the coexistent tag allocation authority template (mandatory, Table 4).
    pub authority_aid: &'a [u8],
    /// `50`: the application label (optional), as bytes.
    pub label: Option<&'a [u8]>,
    /// `5F50`: the uniform resource locator (optional), as bytes.
    pub url: Option<&'a [u8]>,
    /// `AC`: the cryptographic algorithms supported (conditional).
    pub algorithms: Option<Algorithms<'a>>,
}

impl<'a> ApplicationProperties<'a> {
    /// Reads the response data of SELECT, without the status word.
    ///
    /// SP 800-73-5 Part 2 §3.1.1, Tables 3 to 5.
    ///
    /// # Errors
    ///
    /// [`TemplateError`] if `data` is not exactly one `61` template with `4F` and `79` holding `4F`, or
    /// has an `AC` template without an `80` of one byte and the `06` of value `00`.
    pub fn parse(data: &'a [u8]) -> Result<Self, TemplateError> {
        let mut rest = tlv::only(data, TEMPLATE)?;
        let (mut aid, mut authority, mut label, mut url, mut algorithms) =
            (None, None, None, None, None);
        while !rest.is_empty() {
            let (tag, value, tail) = tlv::next(rest)?;
            rest = tail;
            match tag {
                AID if value.is_empty() => return Err(TemplateError::BadValue(tag)),
                AID => tlv::once(&mut aid, tag, value)?,
                AUTHORITY => tlv::once(&mut authority, tag, authority_aid(value)?)?,
                LABEL => tlv::once(&mut label, tag, value)?,
                URL => tlv::once(&mut url, tag, value)?,
                ALGORITHMS => tlv::once(&mut algorithms, tag, Algorithms::parse(value)?)?,
                _ => {}
            }
        }
        Ok(Self {
            aid: aid.ok_or(TemplateError::Missing(AID))?,
            authority_aid: authority.ok_or(TemplateError::Missing(AUTHORITY))?,
            label,
            url,
            algorithms,
        })
    }

    /// The secure messaging cipher suite the card announces: `27` (CS2) or `2E` (CS7) in `AC`, `None` if
    /// it lists neither or has no `AC`. A card that supports secure messaging is required to list one, but
    /// whether it does cannot be told from a template that lists none.
    ///
    /// SP 800-73-5 Part 2 §3.1.1 and §4.1.4, Table 18.
    ///
    /// # Errors
    ///
    /// [`TemplateError::BadValue`] of tag `AC` if it lists both, which §3.1.1 forbids ("but not both"):
    /// a host then has no suite to choose.
    pub fn secure_messaging_suite(&self) -> Result<Option<CipherSuite>, TemplateError> {
        let mut found = None;
        for id in self.algorithms.into_iter().flat_map(Algorithms::ids) {
            let suite = AlgorithmId::from_byte(id).and_then(CipherSuite::from_algorithm_id);
            let Some(suite) = suite else { continue };
            if found.replace(suite).is_some_and(|other| other != suite) {
                return Err(TemplateError::BadValue(ALGORITHMS));
            }
        }
        Ok(found)
    }

    /// Writes the template, objects in the order of Table 3, and returns its length.
    ///
    /// SP 800-73-5 Part 2 §3.1.1, Tables 3 to 5.
    ///
    /// # Errors
    ///
    /// [`BuildError`] if `out` is too short, a value too long or an AID empty (which [`Self::parse`]
    /// refuses); nothing is written then.
    pub fn write(&self, out: &mut [u8]) -> Result<usize, BuildError> {
        if self.aid.is_empty() || self.authority_aid.is_empty() {
            return Err(BuildError::EmptyValue);
        }
        let authority = tlv::size(AID, self.authority_aid.len())?;
        let mut inner = tlv::size(AID, self.aid.len())? + tlv::size(AUTHORITY, authority)?;
        if let Some(label) = self.label {
            inner += tlv::size(LABEL, label.len())?;
        }
        if let Some(url) = self.url {
            inner += tlv::size(URL, url.len())?;
        }
        let mut algorithms = 0;
        if let Some(list) = self.algorithms {
            // Each `80` is three bytes, and the `06` is three.
            algorithms = list
                .ids()
                .try_fold(tlv::size(OID, OID_VALUE.len())?, |n: usize, _| {
                    n.checked_add(3).ok_or(BuildError::TooLong)
                })?;
            inner += tlv::size(ALGORITHMS, algorithms)?;
        }
        let (mut to, len) = Writer::template(out, TEMPLATE, inner)?;
        to.object(AID, self.aid);
        to.header(AUTHORITY, authority);
        to.object(AID, self.authority_aid);
        if let Some(label) = self.label {
            to.object(LABEL, label);
        }
        if let Some(url) = self.url {
            to.object(URL, url);
        }
        if let Some(list) = self.algorithms {
            to.header(ALGORITHMS, algorithms);
            for id in list.ids() {
                to.object(ALGORITHM, &[id]);
            }
            to.object(OID, &OID_VALUE);
        }
        Ok(len)
    }
}

/// The `4F` of a coexistent tag allocation authority template.
///
/// SP 800-73-5 Part 2 §3.1.1, Table 4.
fn authority_aid(mut rest: &[u8]) -> Result<&[u8], TemplateError> {
    let mut aid = None;
    while !rest.is_empty() {
        let (tag, value, tail) = tlv::next(rest)?;
        rest = tail;
        if tag == AID {
            if value.is_empty() {
                return Err(TemplateError::BadValue(tag));
            }
            tlv::once(&mut aid, tag, value)?;
        }
    }
    aid.ok_or(TemplateError::Missing(AID))
}
