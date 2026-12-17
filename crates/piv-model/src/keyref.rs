//! Key references (Part 1 Table 5) and authentication data references (Part 1 Table 4).
//!
//! The two tables share the one-byte reference space but name different things: GENERAL AUTHENTICATE
//! and GENERATE ASYMMETRIC KEY PAIR take a [`KeyRef`], VERIFY, CHANGE REFERENCE DATA and RESET RETRY
//! COUNTER take an [`AuthRef`]. `96` is a valid [`AuthRef`] and not a valid [`KeyRef`], so the types
//! are kept apart.
//!
//! Both share the byte rule of SP 800-73-5 Part 1 §5.1: bits b8 and b5-b1 carry the value, b7 and b6
//! SHALL be 0; b8 = 0 names global reference data and b8 = 1 application-specific reference data.

use crate::access::Access;
use crate::object::{DataObject, RetiredSlot};

/// What a key reference is for.
///
/// SP 800-73-5 Part 1 §5.1, Table 5 ("PIV Key Type") and SP 800-78-5 §6.1, Table 8.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum KeyKind {
    /// PIV Secure Messaging key, `04`.
    SecureMessaging,
    /// PIV Authentication key, `9A`.
    PivAuthentication,
    /// PIV Card Application Administration key, `9B`.
    Administration,
    /// Digital Signature key, `9C`.
    DigitalSignature,
    /// Key Management key, `9D`.
    KeyManagement,
    /// Card Authentication key, `9E`.
    CardAuthentication,
    /// Retired Key Management key 1 to 20, `82` to `95`.
    RetiredKeyManagement,
}

/// A key reference: the P2 of GENERAL AUTHENTICATE and GENERATE ASYMMETRIC KEY PAIR.
///
/// SP 800-73-5 Part 1 §5.1, Table 5; SP 800-78-5 §6.1, Table 8. [`KeyRef::new`] accepts only the
/// values of Table 5: `04`, `82` to `95`, and `9A` to `9E`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct KeyRef(u8);

impl KeyRef {
    /// PIV Secure Messaging key, `04` (contact: Always, contactless: Always).
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 5 and §5.1.2.
    pub const SECURE_MESSAGING: KeyRef = KeyRef(0x04);
    /// PIV Authentication key, `9A`; certificate object `5FC105`.
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 5.
    pub const PIV_AUTH: KeyRef = KeyRef(0x9A);
    /// PIV Card Application Administration key, `9B`; a symmetric key that cannot be generated
    /// on card.
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 5.
    pub const ADMIN: KeyRef = KeyRef(0x9B);
    /// Digital Signature key, `9C`; certificate object `5FC10A`.
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 5.
    pub const SIGNATURE: KeyRef = KeyRef(0x9C);
    /// Key Management key, `9D`; certificate object `5FC10B`.
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 5.
    pub const KEY_MANAGEMENT: KeyRef = KeyRef(0x9D);
    /// Card Authentication key, `9E`; certificate object `5FC101`. A card may also hold a deprecated
    /// symmetric Card Authentication key under the same reference and access rules (Table 5, footnote 12).
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 5.
    ///
    /// Note on the standard's sentence "Exponentiation SHALL NOT be allowed on keys 9A, 9C, and 9E"
    /// (SP 800-73-5 Part 2 §3.2.4, after Table 7): this crate follows the design document's reading. In
    /// Table 7 "Exponentiation" is the name of tag `85`, "a parameter used in ECDH key agreement
    /// protocol", so the sentence is about the ECDH operation. It does not name RSA, tag `80` or tag
    /// `81` and does not by itself forbid RSA decryption on `9E`. No rule in this crate encodes
    /// otherwise; what the card does is the card's behaviour.
    pub const CARD_AUTH: KeyRef = KeyRef(0x9E);

    /// An unchecked constructor for values that are known to be in Table 5.
    pub(crate) const fn from_raw(v: u8) -> Self {
        Self(v)
    }

    /// The key reference for `v`, or `None` unless `v` is a value of Table 5.
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 5.
    #[must_use]
    pub const fn new(v: u8) -> Option<Self> {
        match v {
            0x04 | 0x82..=0x95 | 0x9A..=0x9E => Some(Self(v)),
            _ => None,
        }
    }

    /// The byte value.
    #[must_use]
    pub const fn value(self) -> u8 {
        self.0
    }

    /// The key type.
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 5.
    #[must_use]
    pub const fn kind(self) -> KeyKind {
        match self.0 {
            0x04 => KeyKind::SecureMessaging,
            0x9A => KeyKind::PivAuthentication,
            0x9B => KeyKind::Administration,
            0x9C => KeyKind::DigitalSignature,
            0x9D => KeyKind::KeyManagement,
            0x9E => KeyKind::CardAuthentication,
            _ => KeyKind::RetiredKeyManagement,
        }
    }

    /// The retired slot of a retired key management reference, `82` to `95` (slot 1 to 20).
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 5; Appendix A, Table 8.
    #[must_use]
    pub const fn retired_slot(self) -> Option<RetiredSlot> {
        if self.0 >= 0x82 && self.0 <= 0x95 {
            RetiredSlot::new(self.0 - 0x81)
        } else {
            None
        }
    }

    /// The data object holding the certificate for this key: `5FC105` for `9A`, `5FC10A` for `9C`,
    /// `5FC10B` for `9D`, `5FC101` for `9E`, `5FC10D` to `5FC120` for `82` to `95`. `None` for `04`
    /// (its certificate is the secure messaging CVC, Part 1 §5.1.2) and `9B`.
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 5 and Appendix A, Table 8.
    #[must_use]
    pub const fn certificate(self) -> Option<DataObject> {
        match self.0 {
            0x9A => Some(DataObject::PivAuthCert),
            0x9C => Some(DataObject::SignatureCert),
            0x9D => Some(DataObject::KeyManagementCert),
            0x9E => Some(DataObject::CardAuthCert),
            _ => match self.retired_slot() {
                Some(slot) => Some(DataObject::RetiredKeyManagementCert(slot)),
                None => None,
            },
        }
    }

    /// Whether GENERATE ASYMMETRIC KEY PAIR accepts this reference in P2: `04`, `9A`, `9C`, `9D`, `9E`
    /// only. `9B` is symmetric and the retired keys are not generated.
    ///
    /// SP 800-73-5 Part 2 §3.3.2 (command syntax, P2).
    #[must_use]
    pub const fn generatable(self) -> bool {
        matches!(self.0, 0x04 | 0x9A | 0x9C | 0x9D | 0x9E)
    }

    /// The security condition for use over the contact and contactless interfaces, as `(contact,
    /// contactless)`.
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 5.
    #[must_use]
    pub const fn security_condition(self) -> (Access, Access) {
        match self.0 {
            0x04 | 0x9E => (Access::Always, Access::Always),
            0x9B => (Access::Always, Access::Never),
            0x9C => (
                Access::PinAlwaysOrOccAlways,
                Access::VciAndPinAlwaysOrOccAlways,
            ),
            // 9A, 9D and the retired keys 82 to 95.
            _ => (Access::PinOrOcc, Access::VciAndPinOrOcc),
        }
    }
}

/// What an authentication data reference verifies.
///
/// SP 800-73-5 Part 1 §5.1, Table 4 ("PIV Reference Data Type").
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum AuthKind {
    /// Global PIN, `00`.
    GlobalPin,
    /// PIV Card Application PIN, `80`.
    PivPin,
    /// PIN Unblocking Key, `81`.
    Puk,
    /// Primary Finger OCC, `96`.
    PrimaryFingerOcc,
    /// Secondary Finger OCC, `97`.
    SecondaryFingerOcc,
    /// Pairing Code, `98`.
    PairingCode,
}

/// The "Retry Counter Value" cell of Table 4.
///
/// SP 800-73-5 Part 1 §5.1, Table 4. FIPS 201 allows no more than 10 consecutive activation retries;
/// "Issuers MAY further restrict the maximum retry limit to a lower value".
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum RetryLimit {
    /// "10 or lower".
    TenOrLower,
    /// "Issuer Specific".
    IssuerSpecific,
}

/// The "Number of Unblocks" cell of Table 4.
///
/// SP 800-73-5 Part 1 §5.1, Table 4.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Unblocks {
    /// "Platform Specific" (the Global PIN, whose unblocking is the platform's).
    PlatformSpecific,
    /// "Issuer Specific".
    IssuerSpecific,
}

/// An authentication data reference: the P2 of VERIFY, CHANGE REFERENCE DATA and RESET RETRY COUNTER.
///
/// SP 800-73-5 Part 1 §5.1, Table 4; Part 2 §3.2.1. The retry counter and number-of-unblocks columns are
/// [`AuthRef::retry_limit`] and [`AuthRef::unblocks`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct AuthRef(u8);

impl AuthRef {
    /// Global PIN, `00` (contact: Always, contactless: VCI).
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 4.
    pub const GLOBAL_PIN: AuthRef = AuthRef(0x00);
    /// PIV Card Application PIN, `80` (contact: Always, contactless: VCI).
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 4.
    pub const PIN: AuthRef = AuthRef(0x80);
    /// PIN Unblocking Key, `81` (contact: Always, contactless: Never).
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 4.
    pub const PUK: AuthRef = AuthRef(0x81);
    /// Primary Finger OCC, `96` (contact: Always, contactless: SM).
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 4.
    pub const OCC_PRIMARY: AuthRef = AuthRef(0x96);
    /// Secondary Finger OCC, `97` (contact: Always, contactless: SM).
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 4.
    pub const OCC_SECONDARY: AuthRef = AuthRef(0x97);
    /// Pairing Code, `98` (contact: Always, contactless: SM). Its use over the contact interface serves
    /// no purpose (Table 4, footnote 11), and it has no retry counter (Part 2 §3.2.1, footnote 7).
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 4.
    pub const PAIRING_CODE: AuthRef = AuthRef(0x98);

    /// The reference for `v`, or `None` unless `v` is a value of Table 4: `00`, `80`, `81`, `96`, `97`,
    /// `98`.
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 4.
    #[must_use]
    pub const fn new(v: u8) -> Option<Self> {
        match v {
            0x00 | 0x80 | 0x81 | 0x96..=0x98 => Some(Self(v)),
            _ => None,
        }
    }

    /// The byte value.
    #[must_use]
    pub const fn value(self) -> u8 {
        self.0
    }

    /// What the reference verifies.
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 4.
    #[must_use]
    pub const fn kind(self) -> AuthKind {
        match self.0 {
            0x00 => AuthKind::GlobalPin,
            0x80 => AuthKind::PivPin,
            0x81 => AuthKind::Puk,
            0x96 => AuthKind::PrimaryFingerOcc,
            0x97 => AuthKind::SecondaryFingerOcc,
            _ => AuthKind::PairingCode,
        }
    }

    /// The security condition for use over the contact and contactless interfaces, as `(contact,
    /// contactless)`.
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 4.
    #[must_use]
    pub const fn security_condition(self) -> (Access, Access) {
        match self.0 {
            0x00 | 0x80 => (Access::Always, Access::Vci),
            0x81 => (Access::Always, Access::Never),
            _ => (Access::Always, Access::SecureMessaging),
        }
    }

    /// The "Retry Counter Value" of Table 4: "10 or lower" for the two PINs and the two OCC references,
    /// "Issuer Specific" for the PUK and the pairing code.
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 4. The standard prints "Issuer Specific" in the pairing code row,
    /// while Part 2 §3.2.1 footnote 7 says "There is no retry counter associated with the pairing
    /// code". This method returns what Table 4 prints; [`AuthRef::has_retry_counter`] returns what the
    /// footnote says. Both statements are in the standard and are kept side by side.
    #[must_use]
    pub const fn retry_limit(self) -> RetryLimit {
        match self.0 {
            0x00 | 0x80 | 0x96 | 0x97 => RetryLimit::TenOrLower,
            _ => RetryLimit::IssuerSpecific,
        }
    }

    /// Whether the reference has a retry counter: `false` for the pairing code (`98`), `true` for the
    /// others.
    ///
    /// SP 800-73-5 Part 2 §3.2.1, footnote 7: "There is no retry counter associated with the pairing
    /// code, so the authentication method cannot be blocked for that key reference"; §3.2.1.3: a wrong
    /// pairing code gets `63 00`, not `63 CX`. Part 1 Table 4 prints "Issuer Specific" in that row (see
    /// [`AuthRef::retry_limit`]).
    #[must_use]
    pub const fn has_retry_counter(self) -> bool {
        self.0 != 0x98
    }

    /// The "Number of Unblocks" of Table 4: "Platform Specific" for the Global PIN, "Issuer Specific" for
    /// every other reference.
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 4.
    #[must_use]
    pub const fn unblocks(self) -> Unblocks {
        match self.0 {
            0x00 => Unblocks::PlatformSpecific,
            _ => Unblocks::IssuerSpecific,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_ref_new_accepts_exactly_table_5() {
        let mut accepted = 0;
        for v in 0..=255u8 {
            if KeyRef::new(v).is_some() {
                accepted += 1;
                assert_eq!(v & 0x60, 0, "b7 and b6 SHALL be 0");
            }
        }
        // 04, 9A..9E (5 values) and 82..95 (20 values) plus 04 = 1 + 5 + 20.
        assert_eq!(accepted, 26);
    }

    #[test]
    fn auth_ref_new_accepts_exactly_table_4() {
        let mut accepted = 0;
        for v in 0..=255u8 {
            if AuthRef::new(v).is_some() {
                accepted += 1;
                assert_eq!(v & 0x60, 0);
            }
        }
        assert_eq!(accepted, 6);
    }

    #[test]
    fn retired_slot_round_trips_through_key_ref() {
        for n in 1..=20 {
            let slot = RetiredSlot::new(n).unwrap();
            assert_eq!(slot.key_ref().retired_slot(), Some(slot));
        }
        assert_eq!(KeyRef::PIV_AUTH.retired_slot(), None);
    }
}
