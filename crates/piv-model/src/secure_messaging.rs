//! The constants of PIV secure messaging: the cipher suites, the framing lengths and tags, and the
//! card verifiable certificate formats.
//!
//! SP 800-73-5 Part 2 §4. Constants and lookups only: the key establishment protocol (§4.1.1, §4.1.2),
//! the KDF and its `OtherInfo` (§4.1.6), CMAC, AES and ECDH are not here, and neither is any TLV or APDU
//! codec. Every value below is read from the raw text extraction of the PDF; a value that the text
//! extraction renders ambiguously is left out.

use crate::AlgorithmId;

/// A hash named by Table 18.
///
/// SP 800-73-5 Part 2 §4.1.4, Table 18.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Hash {
    /// SHA-256 (cipher suite 2).
    Sha256,
    /// SHA-384 (cipher suite 7).
    Sha384,
}

/// A PIV secure messaging cipher suite: the columns of Table 18.
///
/// SP 800-73-5 Part 2 §4.1.4, Table 18. If the card supports the VCI and any of `9C`, `9D` or `82` to
/// `95` is a P-384 key, "PIV Card Application SHALL only support cipher suite CS7"; otherwise it MAY
/// support either (§4.1.4).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum CipherSuite {
    /// CS2, 128-bit channel strength, algorithm identifier `27`.
    Cs2,
    /// CS7, 192-bit channel strength, algorithm identifier `2E`.
    Cs7,
}

impl CipherSuite {
    /// Both suites, CS2 first (the column order of Table 18).
    pub const ALL: [CipherSuite; 2] = [CipherSuite::Cs2, CipherSuite::Cs7];

    /// The "Algorithm Identifier (P1)" row of Table 18: `27` or `2E`.
    ///
    /// SP 800-73-5 Part 2 §4.1.4, Table 18; SP 800-78-5 §6.2, Table 9.
    #[must_use]
    pub const fn algorithm_id(self) -> AlgorithmId {
        match self {
            Self::Cs2 => AlgorithmId::CipherSuite2,
            Self::Cs7 => AlgorithmId::CipherSuite7,
        }
    }

    /// The suite for an algorithm identifier, `None` unless it is `27` or `2E`.
    ///
    /// SP 800-73-5 Part 2 §4.1.4, Table 18.
    #[must_use]
    pub const fn from_algorithm_id(id: AlgorithmId) -> Option<Self> {
        match id {
            AlgorithmId::CipherSuite2 => Some(Self::Cs2),
            AlgorithmId::CipherSuite7 => Some(Self::Cs7),
            _ => None,
        }
    }

    /// The channel strength in bits: 128 for CS2, 192 for CS7.
    ///
    /// SP 800-73-5 Part 2 §4.1.4, Table 18 (column headings).
    #[must_use]
    pub const fn channel_strength_bits(self) -> u16 {
        match self {
            Self::Cs2 => 128,
            Self::Cs7 => 192,
        }
    }

    /// The length in bytes of each of the four session keys (SKCFRM, SKMAC, SKRMAC, SKENC): AES-128 is
    /// 16 bytes, AES-256 is 32.
    ///
    /// SP 800-73-5 Part 2 §4.1.4, Table 18 ("AES 128", "AES 256"); §4.1.3, Table 17 ("16 or 32 bytes").
    #[must_use]
    pub const fn session_key_len(self) -> usize {
        match self {
            Self::Cs2 => 16,
            Self::Cs7 => 32,
        }
    }

    /// The curve of the card's secure messaging key (the "CICC public key" row, ECDH) and of the
    /// ECDSA key that signs CICC: P-256 for CS2, P-384 for CS7.
    ///
    /// SP 800-73-5 Part 2 §4.1.4, Table 18.
    #[must_use]
    pub const fn curve(self) -> AlgorithmId {
        match self {
            Self::Cs2 => AlgorithmId::EccP256,
            Self::Cs7 => AlgorithmId::EccP384,
        }
    }

    /// The hash of the CICC signature and of the KDF: SHA-256 for CS2, SHA-384 for CS7.
    ///
    /// SP 800-73-5 Part 2 §4.1.4, Table 18 ("CICC signature", "KDF hash").
    #[must_use]
    pub const fn hash(self) -> Hash {
        match self {
            Self::Cs2 => Hash::Sha256,
            Self::Cs7 => Hash::Sha384,
        }
    }

    /// The length of the card nonce NICC in bytes: 16 for CS2, 24 for CS7.
    ///
    /// SP 800-73-5 Part 2 §4.1.4, Table 18; §4.1.3, Table 17.
    #[must_use]
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::Cs2 => 16,
            Self::Cs7 => 24,
        }
    }

    /// The length in bits of the keying material the KDF derives: 512 for CS2, 1024 for CS7.
    ///
    /// SP 800-73-5 Part 2 §4.1.6 ("len"); §4.1.3, Table 17.
    #[must_use]
    pub const fn kdf_output_bits(self) -> u16 {
        match self {
            Self::Cs2 => 512,
            Self::Cs7 => 1024,
        }
    }
}

/// The protocol control byte CBH sent by the client in the key establishment command: `00`.
///
/// SP 800-73-5 Part 2 §4.1.8 (command data field: "CBH is 0x00").
pub const CONTROL_BYTE_HOST: u8 = 0x00;
/// The length of `IDsH` (client application identifier) and of `IDsICC`, 8 bytes.
///
/// SP 800-73-5 Part 2 §4.1.3, Table 17.
pub const IDS_LEN: usize = 8;
/// The length of the card UUID (GUID), 16 bytes.
///
/// SP 800-73-5 Part 2 §4.1.3, Table 17.
pub const GUID_LEN: usize = 16;
/// The length of `AuthCryptogramICC`: the CMAC "`MacLen` is 128 bits".
///
/// SP 800-73-5 Part 2 §4.1.7.
pub const AUTH_CRYPTOGRAM_LEN: usize = 16;
/// The 6-byte ASCII string `KC_1_V` that starts `MacDatap` of the key confirmation: `4B 43 5F 31 5F 56`.
///
/// SP 800-73-5 Part 2 §4.1.7.
pub const KEY_CONFIRMATION_LABEL: [u8; 6] = [0x4B, 0x43, 0x5F, 0x31, 0x5F, 0x56];

/// Table 21 tag `87`: padding content indicator byte followed by the encrypted data.
///
/// SP 800-73-5 Part 2 §4.2.1, Table 21.
pub const TAG_ENCRYPTED_DATA: u8 = 0x87;
/// Table 21 tag `8E`: cryptographic checksum (MAC).
///
/// SP 800-73-5 Part 2 §4.2.1, Table 21.
pub const TAG_MAC: u8 = 0x8E;
/// Table 21 tag `97`: Le.
///
/// SP 800-73-5 Part 2 §4.2.1, Table 21.
pub const TAG_LE: u8 = 0x97;
/// Table 21 tag `99`: status word.
///
/// SP 800-73-5 Part 2 §4.2.1, Table 21.
pub const TAG_STATUS: u8 = 0x99;

/// The block size of the AES encryption and of the padding, and the length of the MCV, the encoded
/// header and the encryption counter: 16 bytes.
///
/// SP 800-73-5 Part 2 §4.2 (MCV), §4.2.2 (padding, counter), §4.2.3 (header).
pub const BLOCK_LEN: usize = 16;
/// The MCV of the first command and the first response after key establishment: 16 bytes of `00`.
///
/// SP 800-73-5 Part 2 §4.2.
pub const INITIAL_MCV: [u8; 16] = [0; 16];
/// The initial encryption counter after key establishment: `00 .. 00 01`.
///
/// SP 800-73-5 Part 2 §4.2.2.
pub const INITIAL_ENCRYPTION_COUNTER: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
/// The value the most significant byte of the counter is set to when the response IV is made: `80`.
///
/// SP 800-73-5 Part 2 §4.2.2.
pub const RESPONSE_COUNTER_MSB: u8 = 0x80;
/// The first byte of the padding, `80`, followed by zeros up to a multiple of 16; 1 to 16 bytes are
/// added.
///
/// SP 800-73-5 Part 2 §4.2.2.
pub const PADDING_BYTE: u8 = 0x80;
/// The padding content indicator, the first byte of the value of tag `87`: `01`.
///
/// SP 800-73-5 Part 2 §4.2.2.
pub const PADDING_INDICATOR: u8 = 0x01;
/// The CLA used in the MAC computation of every command, even a chained one: `0C`.
///
/// SP 800-73-5 Part 2 §4.2.3.
pub const MAC_CLA: u8 = 0x0C;
/// The twelve bytes that follow `CLA INS P1 P2` in the encoded header: `80` then eleven `00`.
///
/// SP 800-73-5 Part 2 §4.2.3.
pub const MAC_HEADER_PADDING: [u8; 12] = [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// The number of leftmost CMAC bytes sent as the C-MAC or R-MAC: 8.
///
/// SP 800-73-5 Part 2 §4.2.3, §4.2.5.
pub const MAC_TRUNCATED_LEN: usize = 8;
/// The length of the BER-TLV encoded C-MAC or R-MAC (`8E 08` + 8 bytes): 10.
///
/// SP 800-73-5 Part 2 §4.2.4, §4.2.6.
pub const MAC_TLV_LEN: usize = 10;
/// The length of the BER-TLV encoded Le (`97 01 00`): 3.
///
/// SP 800-73-5 Part 2 §4.2.4.
pub const LE_TLV_LEN: usize = 3;
/// The length of the BER-TLV encoded status word (`99 02` SW1 SW2): 4.
///
/// SP 800-73-5 Part 2 §4.2.6.
pub const STATUS_TLV_LEN: usize = 4;
/// The Le field appended to every secure messaging command: one byte, `00`.
///
/// SP 800-73-5 Part 2 §4.2.4.
pub const SM_COMMAND_LE: u8 = 0x00;

/// Which certificate of Tables 19 and 20.
///
/// SP 800-73-5 Part 2 §4.1.5.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum CvcKind {
    /// The secure messaging CVC, CICC (Table 19).
    Card,
    /// The optional Intermediate CVC (Table 20).
    Intermediate,
}

/// Tag `7F21`, the card verifiable certificate.
///
/// SP 800-73-5 Part 2 §4.1.5, Tables 19 and 20.
pub const CVC_TAG: u16 = 0x7F21;
/// The data objects inside a CVC, in the order the tables list them (and in which they must appear):
/// Credential Profile Identifier `5F29`, Issuer Identification Number `42`, Subject Identifier `5F20`,
/// `CardHolderPublicKey` (or `PublicKey`) Data Object `7F49`, Role Identifier `5F4C`, `DigitalSignature`
/// object `5F37`.
///
/// SP 800-73-5 Part 2 §4.1.5, Tables 19 and 20: "The specific data object tags and specified order must
/// be used for both CVCs". The signature covers the first five.
pub const CVC_TAGS: [u16; 6] = [0x5F29, 0x42, 0x5F20, 0x7F49, 0x5F4C, 0x5F37];
/// The value of the Credential Profile Identifier `5F29` (length 1): `80`.
///
/// SP 800-73-5 Part 2 §4.1.5, Tables 19 and 20, and the signed-data formula after Table 19.
pub const CVC_PROFILE_IDENTIFIER: u8 = 0x80;
/// The length of the Issuer Identification Number `42`: 8 bytes.
///
/// SP 800-73-5 Part 2 §4.1.5, Tables 19 and 20.
pub const CVC_IIN_LEN: usize = 8;

impl CvcKind {
    /// The length of the Subject Identifier `5F20`: 16 (the card GUID) for CICC, 8 (the leftmost 8 bytes
    /// of the SHA-1 hash of the public-key object) for the Intermediate CVC.
    ///
    /// SP 800-73-5 Part 2 §4.1.5, Tables 19 and 20.
    #[must_use]
    pub const fn subject_identifier_len(self) -> usize {
        match self {
            Self::Card => 16,
            Self::Intermediate => 8,
        }
    }

    /// The Role Identifier `5F4C` (length 1): `00` for a card-application key CVC, `12` for a
    /// card-application root CVC.
    ///
    /// SP 800-73-5 Part 2 §4.1.5, Tables 19 and 20.
    #[must_use]
    pub const fn role_identifier(self) -> u8 {
        match self {
            Self::Card => 0x00,
            Self::Intermediate => 0x12,
        }
    }
}

/// The OID value bytes (without tag `06` and length) printed for ECDH on P-256: `2A 86 48 CE 3D 03 01 07`.
///
/// SP 800-73-5 Part 2 §4.1.5, Tables 19 and 20 ("Algorithm OID").
pub const OID_ECDH_P256: [u8; 8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
/// The OID value bytes printed for ECDH on P-384: `2B 81 04 00 22`.
///
/// SP 800-73-5 Part 2 §4.1.5, Tables 19 and 20 ("Algorithm OID").
pub const OID_ECDH_P384: [u8; 5] = [0x2B, 0x81, 0x04, 0x00, 0x22];

/// The signature algorithm OID of CICC: `1.2.840.10045.4.3.2` (ECDSA with SHA-256, CS2) or
/// `1.2.840.10045.4.3.3` (ECDSA with SHA-384, CS7); the parameters field is absent.
///
/// SP 800-73-5 Part 2 §4.1.5, Table 19.
#[must_use]
pub const fn card_cvc_signature_oid(suite: CipherSuite) -> &'static str {
    match suite {
        CipherSuite::Cs2 => "1.2.840.10045.4.3.2",
        CipherSuite::Cs7 => "1.2.840.10045.4.3.3",
    }
}

/// The signature algorithm OID of the Intermediate CVC as Table 20 prints it: `1.2.840.113549.1.1.11`,
/// RSA with SHA-256 and PKCS #1 v1.5 padding, parameters NULL. (Table 19 gives ECDSA for CICC; the
/// two tables differ and this crate reports each as printed.)
///
/// SP 800-73-5 Part 2 §4.1.5, Table 20.
pub const INTERMEDIATE_CVC_SIGNATURE_OID: &str = "1.2.840.113549.1.1.11";
