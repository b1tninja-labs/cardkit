//! The entry points of the PIV client API and their return codes (SP 800-73-5 Part 3).
//!
//! Part 3 is optional: its §2 says conformance testing for middleware "is discontinued". The standard
//! gives the return codes by name only, with no numeric values, so none is encoded here.

use crate::keyref::KeyRef;

/// An entry point of the PIV client API.
///
/// SP 800-73-5 Part 3 §3, Table 1.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ClientFunction {
    /// `pivMiddlewareVersion` (§3.1.1).
    MiddlewareVersion,
    /// `pivConnect` (§3.1.2).
    Connect,
    /// `pivDisconnect` (§3.1.3).
    Disconnect,
    /// `pivSelectCardApplication` (§3.2.1).
    SelectCardApplication,
    /// `pivEstablishSecureMessaging` (§3.2.2).
    EstablishSecureMessaging,
    /// `pivLogIntoCardApplication` (§3.2.3).
    LogIntoCardApplication,
    /// `pivGetData` (§3.2.3.1).
    GetData,
    /// `pivLogoutOfCardApplication` (§3.2.4).
    LogoutOfCardApplication,
    /// `pivCrypt` (§3.3.1).
    Crypt,
    /// `pivPutData` (§3.4.1).
    PutData,
    /// `pivGenerateKeyPair` (§3.4.2).
    GenerateKeyPair,
}

/// The "Type" column of Part 3 Table 1.
///
/// SP 800-73-5 Part 3 §3, Table 1. The table groups `pivEstablishSecureMessaging`,
/// `pivLogIntoCardApplication`, `pivGetData` and `pivLogoutOfCardApplication` with
/// `pivSelectCardApplication` under "Data Access", as §3.2 does.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ClientGroup {
    /// "Entry Points for Communication".
    Communication,
    /// "Entry Points for Data Access".
    DataAccess,
    /// "Entry Points for Cryptographic Operations".
    CryptographicOperations,
    /// "Entry Points for Credential Initialization and Administration".
    Administration,
}

/// A return code of the PIV client API, by name.
///
/// SP 800-73-5 Part 3 §3.1 to §3.4. The standard prints names only.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ReturnCode {
    /// `PIV_OK`.
    Ok,
    /// `PIV_INVALID_CARD_HANDLE`.
    InvalidCardHandle,
    /// `PIV_CONNECTION_DESCRIPTION_MALFORMED` (§3.1.2).
    ConnectionDescriptionMalformed,
    /// `PIV_CONNECTION_FAILURE` (§3.1.2).
    ConnectionFailure,
    /// `PIV_CONNECTION_LOCKED` (§3.1.2).
    ConnectionLocked,
    /// `PIV_CARD_READER_ERROR`.
    CardReaderError,
    /// `PIV_CARD_APPLICATION_NOT_FOUND` (§3.2.1).
    CardApplicationNotFound,
    /// `PIV_INSUFFICIENT_BUFFER`: the output is longer than the caller's buffer; the length output
    /// is still set to the true length.
    InsufficientBuffer,
    /// `PIV_SM_FAILED`.
    SmFailed,
    /// `PIV_AUTHENTICATOR_MALFORMED` (§3.2.3).
    AuthenticatorMalformed,
    /// `PIV_AUTHENTICATION_FAILURE` (§3.2.3).
    AuthenticationFailure,
    /// `PIV_SECURITY_CONDITIONS_NOT_SATISFIED`.
    SecurityConditionsNotSatisfied,
    /// `PIV_INVALID_OID` (§3.2.3.1, §3.4.1).
    InvalidOid,
    /// `PIV_DATA_OBJECT_NOT_FOUND` (§3.2.3.1).
    DataObjectNotFound,
    /// `PIV_INVALID_KEYREF_OR_ALGORITHM` (§3.3.1).
    InvalidKeyrefOrAlgorithm,
    /// `PIV_INPUT_BYTES_MALFORMED` (§3.3.1).
    InputBytesMalformed,
    /// `PIV_INSUFFICIENT_CARD_RESOURCE` (§3.4.1).
    InsufficientCardResource,
    /// `PIV_FUNCTION_NOT_SUPPORTED` (§3.4).
    FunctionNotSupported,
    /// `PIV_INVALID_KEY_OR_KEYALG_COMBINATION` (§3.4.2).
    InvalidKeyOrKeyAlgCombination,
    /// `PIV_UNSUPPORTED_CRYPTOGRAPHIC_MECHANISM` (§3.4.2).
    UnsupportedCryptographicMechanism,
}

use ReturnCode as R;

const VERSION_RC: [R; 1] = [R::Ok];
const CONNECT_RC: [R; 4] = [
    R::Ok,
    R::ConnectionDescriptionMalformed,
    R::ConnectionFailure,
    R::ConnectionLocked,
];
const DISCONNECT_RC: [R; 3] = [R::Ok, R::InvalidCardHandle, R::CardReaderError];
const SELECT_RC: [R; 5] = [
    R::Ok,
    R::InvalidCardHandle,
    R::CardApplicationNotFound,
    R::CardReaderError,
    R::InsufficientBuffer,
];
const ESTABLISH_SM_RC: [R; 4] = [R::Ok, R::InvalidCardHandle, R::CardReaderError, R::SmFailed];
const LOG_IN_RC: [R; 7] = [
    R::Ok,
    R::InvalidCardHandle,
    R::AuthenticatorMalformed,
    R::AuthenticationFailure,
    R::SecurityConditionsNotSatisfied,
    R::CardReaderError,
    R::SmFailed,
];
const GET_DATA_RC: [R; 8] = [
    R::Ok,
    R::InvalidCardHandle,
    R::InvalidOid,
    R::DataObjectNotFound,
    R::SecurityConditionsNotSatisfied,
    R::CardReaderError,
    R::SmFailed,
    R::InsufficientBuffer,
];
const LOG_OUT_RC: [R; 3] = [R::Ok, R::InvalidCardHandle, R::CardReaderError];
const CRYPT_RC: [R; 8] = [
    R::Ok,
    R::InvalidCardHandle,
    R::InvalidKeyrefOrAlgorithm,
    R::SecurityConditionsNotSatisfied,
    R::InputBytesMalformed,
    R::CardReaderError,
    R::SmFailed,
    R::InsufficientBuffer,
];
const PUT_DATA_RC: [R; 7] = [
    R::Ok,
    R::InvalidCardHandle,
    R::InvalidOid,
    R::CardReaderError,
    R::InsufficientCardResource,
    R::SecurityConditionsNotSatisfied,
    R::FunctionNotSupported,
];
const GENERATE_RC: [R; 8] = [
    R::Ok,
    R::InvalidCardHandle,
    R::SecurityConditionsNotSatisfied,
    R::FunctionNotSupported,
    R::InvalidKeyOrKeyAlgCombination,
    R::UnsupportedCryptographicMechanism,
    R::CardReaderError,
    R::InsufficientBuffer,
];

impl ClientFunction {
    /// The eleven entry points, in the order of Table 1.
    pub const ALL: [ClientFunction; 11] = [
        Self::MiddlewareVersion,
        Self::Connect,
        Self::Disconnect,
        Self::SelectCardApplication,
        Self::EstablishSecureMessaging,
        Self::LogIntoCardApplication,
        Self::GetData,
        Self::LogoutOfCardApplication,
        Self::Crypt,
        Self::PutData,
        Self::GenerateKeyPair,
    ];

    /// The name of the entry point as Table 1 prints it.
    ///
    /// SP 800-73-5 Part 3 §3, Table 1.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MiddlewareVersion => "pivMiddlewareVersion",
            Self::Connect => "pivConnect",
            Self::Disconnect => "pivDisconnect",
            Self::SelectCardApplication => "pivSelectCardApplication",
            Self::EstablishSecureMessaging => "pivEstablishSecureMessaging",
            Self::LogIntoCardApplication => "pivLogIntoCardApplication",
            Self::GetData => "pivGetData",
            Self::LogoutOfCardApplication => "pivLogoutOfCardApplication",
            Self::Crypt => "pivCrypt",
            Self::PutData => "pivPutData",
            Self::GenerateKeyPair => "pivGenerateKeyPair",
        }
    }

    /// The group of Table 1 and of the subsections §3.1 to §3.4 the entry point is described in.
    ///
    /// SP 800-73-5 Part 3 §3.1 to §3.4. Table 1 groups `pivSelectCardApplication` to
    /// `pivLogoutOfCardApplication` as "Data Access", matching §3.2.
    #[must_use]
    pub const fn group(self) -> ClientGroup {
        match self {
            Self::MiddlewareVersion | Self::Connect | Self::Disconnect => {
                ClientGroup::Communication
            }
            Self::SelectCardApplication
            | Self::EstablishSecureMessaging
            | Self::LogIntoCardApplication
            | Self::GetData
            | Self::LogoutOfCardApplication => ClientGroup::DataAccess,
            Self::Crypt => ClientGroup::CryptographicOperations,
            Self::PutData | Self::GenerateKeyPair => ClientGroup::Administration,
        }
    }

    /// The return codes the standard lists for the entry point, in the order printed.
    ///
    /// SP 800-73-5 Part 3 §3.1.1 to §3.4.2, the "Return Codes" of each entry point. In the text
    /// extraction `PIV_OK` of `pivConnect` sits beside the `cardHandle` parameter rather than in its
    /// list; it is counted here as the first code. `pivPutData`'s list is also displaced in the
    /// extraction but is one block of seven names.
    #[must_use]
    pub const fn return_codes(self) -> &'static [ReturnCode] {
        match self {
            Self::MiddlewareVersion => &VERSION_RC,
            Self::Connect => &CONNECT_RC,
            Self::Disconnect => &DISCONNECT_RC,
            Self::SelectCardApplication => &SELECT_RC,
            Self::EstablishSecureMessaging => &ESTABLISH_SM_RC,
            Self::LogIntoCardApplication => &LOG_IN_RC,
            Self::GetData => &GET_DATA_RC,
            Self::LogoutOfCardApplication => &LOG_OUT_RC,
            Self::Crypt => &CRYPT_RC,
            Self::PutData => &PUT_DATA_RC,
            Self::GenerateKeyPair => &GENERATE_RC,
        }
    }

    /// Whether the entry point may return [`ReturnCode::InsufficientBuffer`].
    #[must_use]
    pub const fn has_output_buffer(self) -> bool {
        let codes = self.return_codes();
        let mut i = 0;
        while i < codes.len() {
            if matches!(codes[i], ReturnCode::InsufficientBuffer) {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Whether middleware that returns the version string "800-73-5 Client API" (without SM) need not
    /// implement the entry point.
    ///
    /// SP 800-73-5 Part 3 §3.1.1: middleware with that string implements every Table 1 function
    /// "except for pivEstablishSecureMessaging".
    #[must_use]
    pub const fn optional_without_sm(self) -> bool {
        matches!(self, Self::EstablishSecureMessaging)
    }

    /// Whether the middleware must return `PIV_FUNCTION_NOT_SUPPORTED` when the card is not reached
    /// over its contact interface.
    ///
    /// SP 800-73-5 Part 3 §3.4: `pivPutData` and `pivGenerateKeyPair`.
    #[must_use]
    pub const fn contact_only(self) -> bool {
        matches!(self, Self::PutData | Self::GenerateKeyPair)
    }
}

/// The return code `pivCrypt` must give for a key reference, if the standard fixes one.
///
/// SP 800-73-5 Part 3 §3.3.1: "If the value of keyReference is '04' (PIV Secure Messaging key), then
/// the PIV Middleware SHALL return `PIV_INVALID_KEYREF_OR_ALGORITHM`."
#[must_use]
pub const fn crypt_return_for_key(key: KeyRef) -> Option<ReturnCode> {
    if key.value() == KeyRef::SECURE_MESSAGING.value() {
        Some(ReturnCode::InvalidKeyrefOrAlgorithm)
    } else {
        None
    }
}

/// The return code `pivGetData` gives when the card returns a zero-length data object.
///
/// SP 800-73-5 Part 3 §3.2.3.1: "If the PIV Card Application returns a zero-length data object, then
/// the PIV Middleware SHALL return `PIV_DATA_OBJECT_NOT_FOUND`."
pub const GET_DATA_EMPTY_OBJECT: ReturnCode = ReturnCode::DataObjectNotFound;

/// The return code `pivLogIntoCardApplication` gives when secure messaging has not been established,
/// because authenticators are never sent over a contactless interface without it.
///
/// SP 800-73-5 Part 3 §3.2.3.
pub const LOG_IN_WITHOUT_SM: ReturnCode = ReturnCode::SecurityConditionsNotSatisfied;

/// The smallest buffer a client allocates for `connectionDescription` ("at least 2048 bytes").
///
/// SP 800-73-5 Part 3 §3.1.2.
pub const CONNECTION_DESCRIPTION_MIN_BUFFER: usize = 2048;

/// Tag of the connection description template, `7F 21`.
///
/// SP 800-73-5 Part 3 §3.1.2, Table 2.
pub const CONNECTION_DESCRIPTION_TAG: [u8; 2] = [0x7F, 0x21];

/// Tag of the authenticator template, `67`.
///
/// SP 800-73-5 Part 3 §3.2.3, Table 3.
pub const AUTHENTICATOR_TEMPLATE_TAG: u8 = 0x67;

/// Tag `81` in the authenticator template ("Reference data", mandatory).
///
/// SP 800-73-5 Part 3 §3.2.3, Table 3.
pub const AUTHENTICATOR_REFERENCE_DATA_TAG: u8 = 0x81;

/// Tag `83` in the authenticator template ("Key reference", mandatory).
///
/// SP 800-73-5 Part 3 §3.2.3, Table 3.
pub const AUTHENTICATOR_KEY_REFERENCE_TAG: u8 = 0x83;

/// The version strings `pivMiddlewareVersion` returns for 800-73-5 middleware, without and with SM.
///
/// SP 800-73-5 Part 3 §3.1.1.
pub const VERSION_STRINGS_800_73_5: [&str; 2] =
    ["800-73-5 Client API", "800-73-5 Client API with SM"];

/// An entry of the connection description template.
///
/// SP 800-73-5 Part 3 §3.1.2, Table 2: the `8x` series names the interface device, the `9x` series
/// the network node; at most one of each appears in a template.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ConnectionElement {
    /// `81`, "Interface device - PC/SC": card reader name.
    PcSc,
    /// `82`, "Interface device - SCP": card reader identifier on terminal equipment.
    Scp,
    /// `83`, "Interface device - EMR": contactless connection using radio transmission.
    Emr,
    /// `84`, "Interface device - IR": contactless connection using infrared transmission.
    Ir,
    /// `85`, "Interface device - PKCS #11".
    Pkcs11,
    /// `86`, "Interface device - `CryptoAPI`".
    CryptoApi,
    /// `90`, "Network node - Local": no network between client and card reader host.
    Local,
    /// `91`, "Network node - IP": IP address of the card reader host.
    Ip,
    /// `92`, "Network node - DNS": Internet domain name of the card reader host.
    Dns,
    /// `93`, "Network node - ISDN": ISDN dialing number string of the terminal equipment.
    Isdn,
}

impl ConnectionElement {
    /// The ten elements of Table 2, in table order.
    pub const ALL: [ConnectionElement; 10] = [
        Self::PcSc,
        Self::Scp,
        Self::Emr,
        Self::Ir,
        Self::Pkcs11,
        Self::CryptoApi,
        Self::Local,
        Self::Ip,
        Self::Dns,
        Self::Isdn,
    ];

    /// The tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::PcSc => 0x81,
            Self::Scp => 0x82,
            Self::Emr => 0x83,
            Self::Ir => 0x84,
            Self::Pkcs11 => 0x85,
            Self::CryptoApi => 0x86,
            Self::Local => 0x90,
            Self::Ip => 0x91,
            Self::Dns => 0x92,
            Self::Isdn => 0x93,
        }
    }

    /// The element for a tag byte, or `None`.
    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        let all = Self::ALL;
        let mut i = 0;
        while i < all.len() {
            if all[i].tag() == tag {
                return Some(all[i]);
            }
            i += 1;
        }
        None
    }

    /// Whether the element is of the `8x` series (interface device) rather than the `9x` series
    /// (network node).
    #[must_use]
    pub const fn is_interface_device(self) -> bool {
        self.tag() & 0xF0 == 0x80
    }
}
