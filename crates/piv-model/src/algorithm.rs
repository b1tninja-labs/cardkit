//! Algorithm identifiers and key sizes (SP 800-78-5) and cryptographic mechanism identifiers
//! (SP 800-73-5 Part 1 Table 6).

use crate::keyref::KeyRef;

/// An algorithm family.
///
/// SP 800-78-5 §6.2, Table 9.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Family {
    /// RSA.
    Rsa,
    /// Elliptic curve.
    Ecc,
    /// AES in ECB mode.
    Aes,
    /// Three-key Triple DES in ECB mode (deprecated).
    TripleDes,
    /// A suite of algorithms for secure messaging and key establishment (`27`, `2E`).
    SecureMessagingSuite,
}

/// The cut-off year of SP 800-78-5 Tables 1 and 10: what is allowed through 2030 and after 2030.
///
/// SP 800-78-5 §6.3, Table 10.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Era {
    /// "Through 2030".
    Through2030,
    /// "After 2030".
    After2030,
}

/// A PIV algorithm identifier: the P1 of GENERAL AUTHENTICATE and the value of tag `80` in the
/// application property template.
///
/// SP 800-78-5 §6.2, Table 9 and SP 800-73-5 Part 1 §5.2. The standard says all other values are
/// reserved for future use, so [`AlgorithmId::from_byte`] returns `None` for them and the enum is
/// `non_exhaustive`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
#[non_exhaustive]
pub enum AlgorithmId {
    /// `00`: 3-key Triple DES, ECB (deprecated, to be removed). SP 800-78-5 Table 9.
    TripleDesEcb00 = 0x00,
    /// `03`: 3-key Triple DES, ECB (deprecated). A second identifier for the same algorithm, as
    /// printed. SP 800-78-5 Table 9.
    TripleDesEcb03 = 0x03,
    /// `05`: RSA, 3072-bit modulus. SP 800-78-5 Table 9.
    Rsa3072 = 0x05,
    /// `06`: RSA, 1024-bit modulus; only for retired key management keys (Table 10).
    /// SP 800-78-5 Table 9.
    Rsa1024 = 0x06,
    /// `07`: RSA, 2048-bit modulus; not allowed after 2030 for `9A`, `9C`, `9D`, `9E` (Table 10).
    /// SP 800-78-5 Table 9.
    Rsa2048 = 0x07,
    /// `08`: AES-128, ECB. SP 800-78-5 Table 9.
    Aes128Ecb = 0x08,
    /// `0A`: AES-192, ECB. SP 800-78-5 Table 9.
    Aes192Ecb = 0x0A,
    /// `0C`: AES-256, ECB. SP 800-78-5 Table 9.
    Aes256Ecb = 0x0C,
    /// `11`: ECC, curve P-256. SP 800-78-5 Table 9.
    EccP256 = 0x11,
    /// `14`: ECC, curve P-384. SP 800-78-5 Table 9.
    EccP384 = 0x14,
    /// `27`: Cipher Suite 2 (CS2), ECDH on P-256 for secure messaging; key `04` only.
    /// SP 800-78-5 Table 9 and §6.2.
    CipherSuite2 = 0x27,
    /// `2E`: Cipher Suite 7 (CS7), ECDH on P-384 for secure messaging; key `04` only.
    /// SP 800-78-5 Table 9 and §6.2.
    CipherSuite7 = 0x2E,
}

impl AlgorithmId {
    /// The algorithm for `b`, or `None` for a reserved value.
    ///
    /// SP 800-78-5 §6.2, Table 9.
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x00 => Some(Self::TripleDesEcb00),
            0x03 => Some(Self::TripleDesEcb03),
            0x05 => Some(Self::Rsa3072),
            0x06 => Some(Self::Rsa1024),
            0x07 => Some(Self::Rsa2048),
            0x08 => Some(Self::Aes128Ecb),
            0x0A => Some(Self::Aes192Ecb),
            0x0C => Some(Self::Aes256Ecb),
            0x11 => Some(Self::EccP256),
            0x14 => Some(Self::EccP384),
            0x27 => Some(Self::CipherSuite2),
            0x2E => Some(Self::CipherSuite7),
            _ => None,
        }
    }

    /// The identifier byte.
    ///
    /// SP 800-78-5 §6.2, Table 9.
    #[must_use]
    pub const fn byte(self) -> u8 {
        self as u8
    }

    /// The family.
    ///
    /// SP 800-78-5 §6.2, Table 9.
    #[must_use]
    pub const fn family(self) -> Family {
        match self {
            Self::TripleDesEcb00 | Self::TripleDesEcb03 => Family::TripleDes,
            Self::Rsa3072 | Self::Rsa1024 | Self::Rsa2048 => Family::Rsa,
            Self::Aes128Ecb | Self::Aes192Ecb | Self::Aes256Ecb => Family::Aes,
            Self::EccP256 | Self::EccP384 => Family::Ecc,
            Self::CipherSuite2 | Self::CipherSuite7 => Family::SecureMessagingSuite,
        }
    }

    /// The key size in bits: the RSA modulus size, the AES key size, the ECC curve size, and 192 for
    /// three-key Triple DES. `None` for the two cipher suites.
    ///
    /// SP 800-78-5 §6.2, Table 9, which prints no size for "3 Key Triple DES". SP 800-67r2 (withdrawn) §3.1
    /// gives three keys and §2 makes each 64 bits, 8 of them parity: 192 bits, 168 of them key bits.
    #[must_use]
    pub const fn key_bits(self) -> Option<u16> {
        match self {
            Self::TripleDesEcb00 | Self::TripleDesEcb03 | Self::Aes192Ecb => Some(192),
            Self::Rsa3072 => Some(3072),
            Self::Rsa1024 => Some(1024),
            Self::Rsa2048 => Some(2048),
            Self::Aes128Ecb => Some(128),
            Self::Aes256Ecb | Self::EccP256 => Some(256),
            Self::EccP384 => Some(384),
            Self::CipherSuite2 | Self::CipherSuite7 => None,
        }
    }

    /// The RSA modulus length in bytes (128, 256 or 384), `None` for other families.
    ///
    /// SP 800-78-5 §6.2, Table 9 (bit sizes); the byte lengths are the bit sizes divided by eight.
    #[must_use]
    pub const fn rsa_modulus_len(self) -> Option<usize> {
        match self {
            Self::Rsa1024 => Some(128),
            Self::Rsa2048 => Some(256),
            Self::Rsa3072 => Some(384),
            _ => None,
        }
    }

    /// The length of the uncompressed ECC point `04 || X || Y`: 65 bytes for P-256, 97 for P-384.
    ///
    /// SP 800-73-5 Part 2 §3.3.2, Table 13: "The length L is 65 bytes for points on Curve P-256 and 97
    /// bytes for points on Curve P-384."
    #[must_use]
    pub const fn ec_point_len(self) -> Option<usize> {
        match self {
            Self::EccP256 => Some(65),
            Self::EccP384 => Some(97),
            _ => None,
        }
    }

    /// The length of one ECC coordinate: 32 bytes for P-256, 48 for P-384.
    ///
    /// SP 800-73-5 Part 2 Appendix A.5.2.1.1 ("The length of each coordinate (X and Y) is 32 bytes",
    /// P-256). For P-384: Part 2 §4.1.6 converts coordinates as SP 800-56A Rev. 3 Appendix C.2 does, to the
    /// byte length of the field size, and the P-384 prime has 384 bits (SP 800-186 §G.1.3).
    #[must_use]
    pub const fn ec_coordinate_len(self) -> Option<usize> {
        match self {
            Self::EccP256 => Some(32),
            Self::EccP384 => Some(48),
            _ => None,
        }
    }

    /// Whether the standard marks the identifier deprecated: `00` and `03`.
    ///
    /// SP 800-78-5 §6.2, Table 9 and the note below it.
    #[must_use]
    pub const fn deprecated(self) -> bool {
        matches!(self, Self::TripleDesEcb00 | Self::TripleDesEcb03)
    }

    /// Whether this algorithm may be used with `key` in `era`: the primary row of Table 10 for the
    /// key. For `9E` that is the asymmetric Card Authentication key; use
    /// [`AlgorithmId::allowed_for_row`] with [`KeyRow::CardAuthenticationSymmetric`] for the
    /// deprecated symmetric one.
    ///
    /// SP 800-78-5 §6.3, Table 10.
    #[must_use]
    pub const fn allowed_for(self, key: KeyRef, era: Era) -> bool {
        self.allowed_for_row(KeyRow::of(key), era)
    }

    /// Whether this algorithm is listed in the `row` of Table 10 for `era`.
    ///
    /// SP 800-78-5 §6.3, Table 10.
    #[must_use]
    pub const fn allowed_for_row(self, row: KeyRow, era: Era) -> bool {
        let list = row.permitted(era);
        let mut i = 0;
        while i < list.len() {
            if list[i] as u8 == self as u8 {
                return true;
            }
            i += 1;
        }
        false
    }
}

/// A row of SP 800-78-5 Table 10.
///
/// SP 800-78-5 §6.3, Table 10. `9E` has two rows (asymmetric and the deprecated symmetric key) that
/// share a key reference, which is why a row is not the same thing as a [`KeyRef`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum KeyRow {
    /// PIV Secure Messaging key, `04`.
    SecureMessaging,
    /// Retired key management keys, `82` to `95`.
    RetiredKeyManagement,
    /// PIV Authentication key, `9A`.
    PivAuthentication,
    /// PIV Card Application Administration key, `9B`.
    Administration,
    /// Digital signature key, `9C`.
    DigitalSignature,
    /// Key management key, `9D`.
    KeyManagement,
    /// Asymmetric Card Authentication key, `9E`.
    CardAuthenticationAsymmetric,
    /// Symmetric Card Authentication key (deprecated), `9E`.
    CardAuthenticationSymmetric,
}

const SM_SUITES: [AlgorithmId; 2] = [AlgorithmId::CipherSuite2, AlgorithmId::CipherSuite7];
const RETIRED: [AlgorithmId; 5] = [
    AlgorithmId::Rsa3072,
    AlgorithmId::Rsa1024,
    AlgorithmId::Rsa2048,
    AlgorithmId::EccP256,
    AlgorithmId::EccP384,
];
const ASYM_THROUGH_2030: [AlgorithmId; 4] = [
    AlgorithmId::Rsa3072,
    AlgorithmId::Rsa2048,
    AlgorithmId::EccP256,
    AlgorithmId::EccP384,
];
const ASYM_AFTER_2030: [AlgorithmId; 3] = [
    AlgorithmId::Rsa3072,
    AlgorithmId::EccP256,
    AlgorithmId::EccP384,
];
const SYM_THROUGH_2030: [AlgorithmId; 5] = [
    AlgorithmId::TripleDesEcb00,
    AlgorithmId::TripleDesEcb03,
    AlgorithmId::Aes128Ecb,
    AlgorithmId::Aes192Ecb,
    AlgorithmId::Aes256Ecb,
];
const SYM_AFTER_2030: [AlgorithmId; 3] = [
    AlgorithmId::Aes128Ecb,
    AlgorithmId::Aes192Ecb,
    AlgorithmId::Aes256Ecb,
];

impl KeyRow {
    /// The primary Table 10 row for a key reference (`9E` maps to the asymmetric row).
    ///
    /// SP 800-78-5 §6.3, Table 10.
    #[must_use]
    pub const fn of(key: KeyRef) -> Self {
        match key.value() {
            0x04 => Self::SecureMessaging,
            0x9A => Self::PivAuthentication,
            0x9B => Self::Administration,
            0x9C => Self::DigitalSignature,
            0x9D => Self::KeyManagement,
            0x9E => Self::CardAuthenticationAsymmetric,
            _ => Self::RetiredKeyManagement,
        }
    }

    /// The algorithm identifiers listed for this row in `era`.
    ///
    /// SP 800-78-5 §6.3, Table 10.
    #[must_use]
    pub const fn permitted(self, era: Era) -> &'static [AlgorithmId] {
        match (self, era) {
            (Self::SecureMessaging, _) => &SM_SUITES,
            (Self::RetiredKeyManagement, _) => &RETIRED,
            (
                Self::PivAuthentication
                | Self::DigitalSignature
                | Self::KeyManagement
                | Self::CardAuthenticationAsymmetric,
                Era::Through2030,
            ) => &ASYM_THROUGH_2030,
            (
                Self::PivAuthentication
                | Self::DigitalSignature
                | Self::KeyManagement
                | Self::CardAuthenticationAsymmetric,
                Era::After2030,
            ) => &ASYM_AFTER_2030,
            (Self::Administration | Self::CardAuthenticationSymmetric, Era::Through2030) => {
                &SYM_THROUGH_2030
            }
            (Self::Administration | Self::CardAuthenticationSymmetric, Era::After2030) => {
                &SYM_AFTER_2030
            }
        }
    }
}

/// A cryptographic mechanism identifier: the value of tag `80` in the control reference template of
/// GENERATE ASYMMETRIC KEY PAIR.
///
/// SP 800-73-5 Part 1 §5.3, Table 6; Part 2 §3.3.2, Table 11. Only four values exist; `06` (RSA 1024)
/// and the symmetric identifiers cannot be generated, and all other values are reserved.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
pub enum MechanismId {
    /// `05`: RSA 3072, with an optional public exponent encoded big-endian.
    Rsa3072 = 0x05,
    /// `07`: RSA 2048, with an optional public exponent encoded big-endian.
    Rsa2048 = 0x07,
    /// `11`: ECC, curve P-256, no parameter.
    EccP256 = 0x11,
    /// `14`: ECC, curve P-384, no parameter.
    EccP384 = 0x14,
}

impl MechanismId {
    /// The mechanism for `b`, or `None`.
    ///
    /// SP 800-73-5 Part 1 §5.3, Table 6.
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x05 => Some(Self::Rsa3072),
            0x07 => Some(Self::Rsa2048),
            0x11 => Some(Self::EccP256),
            0x14 => Some(Self::EccP384),
            _ => None,
        }
    }

    /// The identifier byte.
    ///
    /// SP 800-73-5 Part 1 §5.3, Table 6.
    #[must_use]
    pub const fn byte(self) -> u8 {
        self as u8
    }

    /// The algorithm identifier with the same byte value.
    ///
    /// SP 800-73-5 Part 1 §5.3, Table 6; SP 800-78-5 Table 9.
    #[must_use]
    pub const fn algorithm(self) -> AlgorithmId {
        match self {
            Self::Rsa3072 => AlgorithmId::Rsa3072,
            Self::Rsa2048 => AlgorithmId::Rsa2048,
            Self::EccP256 => AlgorithmId::EccP256,
            Self::EccP384 => AlgorithmId::EccP384,
        }
    }

    /// Whether tag `81` may carry a public exponent ("Optional public exponent encoded big-endian"):
    /// the RSA mechanisms do and the ECC mechanisms take no parameter.
    ///
    /// SP 800-73-5 Part 1 §5.3, Table 6.
    #[must_use]
    pub const fn takes_exponent(self) -> bool {
        matches!(self, Self::Rsa3072 | Self::Rsa2048)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_byte_round_trips_for_every_byte() {
        let mut known = 0;
        for b in 0..=255u8 {
            if let Some(a) = AlgorithmId::from_byte(b) {
                known += 1;
                assert_eq!(a.byte(), b);
            }
        }
        assert_eq!(known, 12);
    }

    #[test]
    fn mechanisms_are_a_subset_of_algorithms_with_the_same_byte() {
        for b in 0..=255u8 {
            if let Some(m) = MechanismId::from_byte(b) {
                assert_eq!(m.algorithm().byte(), b);
            }
        }
    }

    #[test]
    fn every_listed_algorithm_is_a_known_identifier() {
        for row in [
            KeyRow::SecureMessaging,
            KeyRow::RetiredKeyManagement,
            KeyRow::PivAuthentication,
            KeyRow::Administration,
            KeyRow::DigitalSignature,
            KeyRow::KeyManagement,
            KeyRow::CardAuthenticationAsymmetric,
            KeyRow::CardAuthenticationSymmetric,
        ] {
            for era in [Era::Through2030, Era::After2030] {
                for a in row.permitted(era) {
                    assert!(AlgorithmId::from_byte(a.byte()).is_some());
                    assert!(a.allowed_for_row(row, era));
                }
            }
        }
    }
}
