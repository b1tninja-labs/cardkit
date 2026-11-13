//! BER-TLV tags used in the command interface and inside the common data objects.
//!
//! The tags inside a container "do not conform to BER-TLV requirements" (SP 800-73-5 Part 1 §4.1.1,
//! footnote 10): an inner tag such as `0x30` or `0xBC` is a literal and a generic BER parser may misread
//! some of them. A decoder must treat inner tags as opaque bytes per object. On the wire a GET DATA
//! response is `53 L { inner TLVs in the order listed }` and cards return all elements, in order, with no
//! partial reads (Part 1 Appendix A, introduction).
//!
//! Tags are `u8` unless they are two bytes, in which case they are `u16`.

/// `53`: the data object wrapper in GET DATA responses and PUT DATA command data. `53 00` is an empty
/// object (see [`crate::EMPTY_DATA_OBJECT`]).
///
/// SP 800-73-5 Part 2 §3.1.2, Table 10 of §3.3.1.
pub const DATA_WRAPPER: u8 = 0x53;
/// `5C`: the tag list in GET DATA and PUT DATA.
///
/// SP 800-73-5 Part 2 §3.1.2, Table 6; §3.3.1, Table 10.
pub const TAG_LIST: u8 = 0x5C;
/// `61`: the application property template returned by SELECT.
///
/// SP 800-73-5 Part 2 §3.1.1, Table 3.
pub const APT: u8 = 0x61;
/// `4F`: an application identifier (in the APT, in the coexistent tag allocation authority template and
/// in the Discovery Object).
///
/// SP 800-73-5 Part 2 §3.1.1, Tables 3 and 4; Part 1 §3.3.2.
pub const AID: u8 = 0x4F;
/// `79`: the coexistent tag allocation authority template in the APT.
///
/// SP 800-73-5 Part 2 §3.1.1, Table 3.
pub const COEXISTENT_TAG_ALLOCATION_AUTHORITY: u8 = 0x79;
/// `50`: the optional application label in the APT.
///
/// SP 800-73-5 Part 2 §3.1.1, Table 3.
pub const APPLICATION_LABEL: u8 = 0x50;
/// `5F50`: the optional uniform resource locator in the APT.
///
/// SP 800-73-5 Part 2 §3.1.1, Table 3.
pub const URL: u16 = 0x5F50;
/// `AC`: the cryptographic algorithm identifier template in the APT (Table 5). It encapsulates repeated
/// `80` (algorithm identifier) and `06` (object identifier, value `00`) elements. The same tag `AC` is
/// the control reference template of GENERATE ASYMMETRIC KEY PAIR (Table 11).
///
/// SP 800-73-5 Part 2 §3.1.1, Tables 3 and 5; §3.3.2, Table 11.
pub const ALGORITHM_TEMPLATE: u8 = 0xAC;
/// `06`: the object identifier element inside the `AC` template of the APT; its value is `00`.
///
/// SP 800-73-5 Part 2 §3.1.1, Table 5.
pub const ALGORITHM_OBJECT_IDENTIFIER: u8 = 0x06;

/// `70`: the X.509 certificate in a certificate object.
///
/// SP 800-73-5 Part 1 Appendix A, Tables 11, 16 to 18, 21 to 40 and 43.
pub const CERT: u8 = 0x70;
/// `71`: `CertInfo`, one byte (see [`crate::CertInfo`]).
///
/// SP 800-73-5 Part 1 Appendix A, Tables 11, 16 to 18, 21 to 40 and 43.
pub const CERT_INFO: u8 = 0x71;
/// `72`: MSCUID, optional, present only in the retired key management certificate objects (historic).
///
/// SP 800-73-5 Part 1 Appendix A, Tables 21 to 40.
pub const MSCUID: u8 = 0x72;
/// `FE`: the error detection code, length 0 in every object that carries it.
///
/// SP 800-73-5 Part 1 Appendix A, Tables 9 to 44.
pub const ERROR_DETECTION: u8 = 0xFE;

/// `7C`: the dynamic authentication template of GENERAL AUTHENTICATE.
///
/// SP 800-73-5 Part 2 §3.2.4, Table 7.
pub const DYN_AUTH_TEMPLATE: u8 = 0x7C;
/// `80`: Witness in the dynamic authentication template, and also the cryptographic mechanism
/// identifier in the `AC` control reference template of GENERATE ASYMMETRIC KEY PAIR.
///
/// SP 800-73-5 Part 2 §3.2.4, Table 7; §3.3.2, Table 11.
pub const WITNESS: u8 = 0x80;
/// `81`: Challenge in the dynamic authentication template, and also the parameter (for example the RSA
/// public exponent) in the `AC` control reference template.
///
/// SP 800-73-5 Part 2 §3.2.4, Table 7; §3.3.2, Table 11.
pub const CHALLENGE: u8 = 0x81;
/// `82`: Response in the dynamic authentication template.
///
/// SP 800-73-5 Part 2 §3.2.4, Table 7.
pub const RESPONSE: u8 = 0x82;
/// `85`: "Exponentiation" in the dynamic authentication template: "A parameter used in ECDH key
/// agreement protocol", the other party's point `04 || X || Y`. The sentence "Exponentiation SHALL NOT
/// be allowed on keys 9A, 9C, and 9E" is about this tag.
///
/// SP 800-73-5 Part 2 §3.2.4, Table 7.
pub const EXPONENTIATION: u8 = 0x85;
/// `80` in the `AC` control reference template of GENERATE ASYMMETRIC KEY PAIR: the cryptographic
/// mechanism identifier (mandatory); same value as [`WITNESS`].
///
/// SP 800-73-5 Part 2 §3.3.2, Table 11.
pub const MECHANISM_IDENTIFIER: u8 = 0x80;
/// `81` in the `AC` control reference template: the mechanism parameter (conditional); same value as
/// [`CHALLENGE`].
///
/// SP 800-73-5 Part 2 §3.3.2, Table 11.
pub const MECHANISM_PARAMETER: u8 = 0x81;
/// `7F49`: the public key template in the GENERATE ASYMMETRIC KEY PAIR response.
///
/// SP 800-73-5 Part 2 §3.3.2, Table 12.
pub const PUBLIC_KEY_TEMPLATE: u16 = 0x7F49;
/// `81` in the `7F49` template: the RSA modulus.
///
/// SP 800-73-5 Part 2 §3.3.2, Table 12.
pub const RSA_MODULUS: u8 = 0x81;
/// `82` in the `7F49` template: the RSA public exponent.
///
/// SP 800-73-5 Part 2 §3.3.2, Table 12.
pub const RSA_PUBLIC_EXPONENT: u8 = 0x82;
/// `86` in the `7F49` template: the ECC point `04 || X || Y`, 65 bytes for P-256 and 97 for P-384.
///
/// SP 800-73-5 Part 2 §3.3.2, Tables 12 and 13.
pub const EC_POINT: u8 = 0x86;

/// Inner tags of the Card Capability Container (container `DB00`, tag `5FC107`).
///
/// SP 800-73-5 Part 1 Appendix A, Table 9. The value lengths there are 0 or 21 for `F0`, 0 or 1 for
/// `F1`, `F2` and `F4`, 128 for `F3`, 1 for `F5`, 0 or 17 for `F6`, and 0 for the rest.
pub mod ccc {
    /// `F0`: Card Identifier.
    pub const CARD_IDENTIFIER: u8 = 0xF0;
    /// `F1`: Capability Container version number.
    pub const CC_VERSION: u8 = 0xF1;
    /// `F2`: Capability Grammar version number.
    pub const GRAMMAR_VERSION: u8 = 0xF2;
    /// `F3`: Applications `CardURL`.
    pub const APPLICATIONS_CARD_URL: u8 = 0xF3;
    /// `F4`: PKCS#15.
    pub const PKCS15: u8 = 0xF4;
    /// `F5`: Registered Data Model number (see [`crate::DATA_MODEL_NUMBER`]).
    pub const REGISTERED_DATA_MODEL: u8 = 0xF5;
    /// `F6`: Access Control Rule Table.
    pub const ACCESS_CONTROL_RULE_TABLE: u8 = 0xF6;
    /// `F7`: Card APDUs.
    pub const CARD_APDUS: u8 = 0xF7;
    /// `FA`: Redirection Tag.
    pub const REDIRECTION_TAG: u8 = 0xFA;
    /// `FB`: Capability Tuples.
    pub const CAPABILITY_TUPLES: u8 = 0xFB;
    /// `FC`: Status Tuples.
    pub const STATUS_TUPLES: u8 = 0xFC;
    /// `FD`: Next CCC.
    pub const NEXT_CCC: u8 = 0xFD;
    /// `FE`: Error Detection Code.
    pub const ERROR_DETECTION: u8 = 0xFE;
}

/// Inner tags of the Card Holder Unique Identifier (container `3000`, tag `5FC102`).
///
/// SP 800-73-5 Part 1 Appendix A, Table 10. Lengths: FASC-N 25, GUID 16, expiration date 8
/// (YYYYMMDD), cardholder UUID 16, signature variable, error detection code 0.
pub mod chuid {
    /// `30`: FASC-N.
    pub const FASC_N: u8 = 0x30;
    /// `34`: GUID.
    pub const GUID: u8 = 0x34;
    /// `35`: Expiration Date, YYYYMMDD.
    pub const EXPIRATION_DATE: u8 = 0x35;
    /// `36`: Cardholder UUID (optional).
    pub const CARDHOLDER_UUID: u8 = 0x36;
    /// `3E`: Issuer Asymmetric Signature.
    pub const ISSUER_ASYMMETRIC_SIGNATURE: u8 = 0x3E;
    /// `FE`: Error Detection Code.
    pub const ERROR_DETECTION: u8 = 0xFE;
}

/// Inner tags of the biometric objects: Cardholder Fingerprints, Facial Image and Iris Images.
///
/// SP 800-73-5 Part 1 Appendix A, Tables 12, 14 and 41.
pub mod biometric {
    /// `BC`: the image data (fingerprints I and II, facial image or iris images).
    pub const IMAGE_DATA: u8 = 0xBC;
    /// `FE`: Error Detection Code.
    pub const ERROR_DETECTION: u8 = 0xFE;
}

/// Inner tags of the Security Object (container `9000`, tag `5FC106`).
///
/// SP 800-73-5 Part 1 Appendix A, Table 13.
pub mod security_object {
    /// `BA`: Mapping of Data Group to `ContainerID`.
    pub const MAPPING_OF_DG_TO_CONTAINER_ID: u8 = 0xBA;
    /// `BB`: Security Object.
    pub const SECURITY_OBJECT: u8 = 0xBB;
    /// `FE`: Error Detection Code.
    pub const ERROR_DETECTION: u8 = 0xFE;
}

/// Inner tags of Printed Information (container `3001`, tag `5FC109`).
///
/// SP 800-73-5 Part 1 Appendix A, Table 15.
pub mod printed_info {
    /// `01`: Name.
    pub const NAME: u8 = 0x01;
    /// `02`: Employee Affiliation.
    pub const EMPLOYEE_AFFILIATION: u8 = 0x02;
    /// `04`: Expiration date, YYYYMMMDD.
    pub const EXPIRATION_DATE: u8 = 0x04;
    /// `05`: Agency Card Serial Number.
    pub const AGENCY_CARD_SERIAL_NUMBER: u8 = 0x05;
    /// `06`: Issuer Identification.
    pub const ISSUER_IDENTIFICATION: u8 = 0x06;
    /// `07`: Organization Affiliation, line 1 (optional).
    pub const ORGANIZATION_AFFILIATION_1: u8 = 0x07;
    /// `08`: Organization Affiliation, line 2 (optional).
    pub const ORGANIZATION_AFFILIATION_2: u8 = 0x08;
    /// `FE`: Error Detection Code.
    pub const ERROR_DETECTION: u8 = 0xFE;
}

/// Inner tags of the Discovery Object (tag `7E`, container `6050`). The object is not wrapped in `53`.
///
/// SP 800-73-5 Part 1 §3.3.2 and Appendix A, Table 19.
pub mod discovery {
    /// `4F`: the PIV Card Application AID (`4F 0B` and the 11 bytes of [`crate::PIV_AID`]).
    pub const AID: u8 = 0x4F;
    /// `5F2F`: the PIN Usage Policy, two bytes (see [`crate::PinUsagePolicy`]).
    pub const PIN_USAGE_POLICY: u16 = 0x5F2F;
}

/// Inner tags of the Key History Object (container `6060`, tag `5FC10C`).
///
/// SP 800-73-5 Part 1 Appendix A, Table 20.
pub mod key_history {
    /// `C1`: keysWithOnCardCerts.
    pub const KEYS_WITH_ON_CARD_CERTS: u8 = 0xC1;
    /// `C2`: keysWithOffCardCerts.
    pub const KEYS_WITH_OFF_CARD_CERTS: u8 = 0xC2;
    /// `F3`: offCardCertURL, conditional: present if keysWithOffCardCerts is greater than zero and
    /// absent if both counts are zero (Table 20, footnote 25).
    pub const OFF_CARD_CERT_URL: u8 = 0xF3;
    /// `FE`: Error Detection Code.
    pub const ERROR_DETECTION: u8 = 0xFE;
}

/// Tags of the BIT Group Template (tag `7F61`, container `1016`). The object is not wrapped in `53`.
///
/// SP 800-73-5 Part 1 Appendix A, Table 42.
pub mod bit_group {
    /// `7F61`: the object tag itself.
    pub const TEMPLATE: u16 = 0x7F61;
    /// `02`: Number of Fingers.
    pub const NUMBER_OF_FINGERS: u8 = 0x02;
    /// `7F60`: a BIT for a finger (first, and optionally second).
    pub const BIT: u16 = 0x7F60;
}

/// Inner tags of the Secure Messaging Certificate Signer (container `1017`, tag `5FC122`).
///
/// SP 800-73-5 Part 1 Appendix A, Table 43. `70` and `71` are as in a certificate object, and the
/// `CertInfo` describes the `70` certificate.
pub mod smcs {
    /// `70`: X.509 Certificate for Content Signing.
    pub const CONTENT_SIGNING_CERT: u8 = 0x70;
    /// `71`: `CertInfo` of the content signing certificate.
    pub const CERT_INFO: u8 = 0x71;
    /// `7F21`: Intermediate CVC (conditional, stored uncompressed).
    pub const INTERMEDIATE_CVC: u16 = 0x7F21;
    /// `FE`: Error Detection Code.
    pub const ERROR_DETECTION: u8 = 0xFE;
}

/// Inner tags of the Pairing Code Reference Data Container (container `1018`, tag `5FC123`).
///
/// SP 800-73-5 Part 1 Appendix A, Table 44.
pub mod pairing {
    /// `99`: the pairing code, 8 ASCII digits (Part 1 §5.1.3).
    pub const PAIRING_CODE: u8 = 0x99;
    /// `FE`: Error Detection Code.
    pub const ERROR_DETECTION: u8 = 0xFE;
}
