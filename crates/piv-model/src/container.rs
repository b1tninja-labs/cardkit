//! Container minimum capacities and the TLV elements of each container.
//!
//! The capacity of every container is the "Container Minimum Capacity (Bytes)" column of SP 800-73-5 Part
//! 1 Appendix A, Table 8. The elements of a container are the rows of Tables 9 to 44 of the same
//! appendix.
//!
//! In the extracted text the footnote markers are glued to the figures (`185619` is 1856 with footnote
//! 19). They are not glued in the PDF: a marker is a separate run of text at 6.5 pt, and every figure
//! here was read from the runs of 10 pt text. Table 8's capacity cells carry no marker at all (the only
//! marker, 17, is on the column heading). The Table 20 row "keysWithOffCardCerts" prints `124`, which is
//! the figure 1 and footnote 24.

use crate::object::{DataObject, Requirement};

/// The value type printed in the "Type" column of Tables 9 to 44.
///
/// SP 800-73-5 Part 1 Appendix A, Tables 9 to 44 ("Type").
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum ElementType {
    /// "Fixed".
    Fixed,
    /// "Variable".
    Variable,
    /// "LRC": the Error Detection Code, whose value the standard sets to zero bytes.
    Lrc,
    /// "Date (YYYYMMDD)" in Table 10, or "Date (YYYYMMMDD)" in Table 15, as printed.
    Date,
    /// "Text (ASCII)".
    Text,
    /// "Fixed Text (ASCII)".
    FixedText,
}

/// What the standard says about how binding a "Max. Bytes" figure is.
///
/// SP 800-73-5 Part 1 Appendix A, Tables 9 to 44 and their footnotes 18 to 23, 26 to 28 and 30.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum MaxBytesNote {
    /// Nothing is said: the figure is the maximum length of the value field.
    None,
    /// A footnote says "This is the recommended length" and that the data "can exceed" it.
    Recommended,
    /// The marker cell is the text "Error! Bookmark not defined." (a broken cross-reference in the
    /// source) in Tables 39 and 40, so whether the figure is a recommendation is not stated there.
    Unread,
}

/// One TLV element of a container.
///
/// SP 800-73-5 Part 1 Appendix A, Tables 9 to 44. "Max. Bytes" is the length of the value field (V) of
/// the BER-TLV element, not of the whole element (the paragraph before Table 9).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Element {
    /// The tag, `0xF0` to `0x7F60`, as printed in the "Tag" column.
    pub tag: u16,
    /// The name as printed in the "Data Element (TLV)" column, without footnote markers.
    pub name: &'static str,
    /// The "Type" column.
    pub value_type: ElementType,
    /// The "Max. Bytes" column.
    pub max_bytes: u16,
    /// Whether the value may be absent: the Table 9 cells printed "0 or N".
    pub may_be_empty: bool,
    /// Mandatory unless the row is labelled "(Optional)" or "(Conditional)": "all data elements of the
    /// following data objects are mandatory unless specified as optional or conditional" (the paragraph
    /// before Table 9).
    pub presence: Requirement,
    /// How binding `max_bytes` is.
    pub note: MaxBytesNote,
}

impl Element {
    const fn new(tag: u16, name: &'static str, value_type: ElementType, max_bytes: u16) -> Self {
        Self {
            tag,
            name,
            value_type,
            max_bytes,
            may_be_empty: false,
            presence: Requirement::Mandatory,
            note: MaxBytesNote::None,
        }
    }

    const fn zero_or(mut self) -> Self {
        self.may_be_empty = true;
        self
    }

    const fn optional(mut self) -> Self {
        self.presence = Requirement::Optional;
        self
    }

    const fn conditional(mut self) -> Self {
        self.presence = Requirement::Conditional;
        self
    }

    const fn recommended(mut self) -> Self {
        self.note = MaxBytesNote::Recommended;
        self
    }

    const fn unread(mut self) -> Self {
        self.note = MaxBytesNote::Unread;
        self
    }
}

use ElementType::{Date, Fixed, FixedText, Lrc, Text, Variable};

const fn edc() -> Element {
    Element::new(0xFE, "Error Detection Code", Lrc, 0)
}

const fn cert(name: &'static str) -> Element {
    Element::new(0x70, name, Variable, 1856)
}

const CERT_INFO: Element = Element::new(0x71, "CertInfo", Fixed, 1);

/// Table 9.
static CCC: [Element; 13] = [
    Element::new(0xF0, "Card Identifier", Fixed, 21).zero_or(),
    Element::new(0xF1, "Capability Container version number", Fixed, 1).zero_or(),
    Element::new(0xF2, "Capability Grammar version number", Fixed, 1).zero_or(),
    Element::new(0xF3, "Applications CardURL", Variable, 128),
    Element::new(0xF4, "PKCS#15", Fixed, 1).zero_or(),
    Element::new(0xF5, "Registered Data Model number", Fixed, 1),
    Element::new(0xF6, "Access Control Rule Table", Fixed, 17).zero_or(),
    Element::new(0xF7, "Card APDUs", Fixed, 0),
    Element::new(0xFA, "Redirection Tag", Fixed, 0),
    Element::new(0xFB, "Capability Tuples (CTs)", Fixed, 0),
    Element::new(0xFC, "Status Tuples (STs)", Fixed, 0),
    Element::new(0xFD, "Next CCC", Fixed, 0),
    edc(),
];

/// Table 10.
static CHUID: [Element; 6] = [
    Element::new(0x30, "FASC-N", Fixed, 25),
    Element::new(0x34, "GUID", Fixed, 16),
    Element::new(0x35, "Expiration Date", Date, 8),
    Element::new(0x36, "Cardholder UUID", Fixed, 16).optional(),
    Element::new(0x3E, "Issuer Asymmetric Signature", Variable, 2816),
    edc(),
];

/// Tables 11, 16, 17 and 18.
static CERT_OBJECT: [Element; 3] = [cert("Certificate").recommended(), CERT_INFO, edc()];

/// Table 12.
static FINGERPRINTS: [Element; 2] = [
    Element::new(0xBC, "Fingerprint I & II", Variable, 4000).recommended(),
    edc(),
];

/// Table 13.
static SECURITY_OBJECT: [Element; 3] = [
    Element::new(0xBA, "Mapping of DG to ContainerID", Variable, 30),
    Element::new(0xBB, "Security Object", Variable, 1298),
    edc(),
];

/// Table 14.
static FACIAL_IMAGE: [Element; 2] = [
    Element::new(0xBC, "Facial Image", Variable, 12704).recommended(),
    edc(),
];

/// Table 15.
static PRINTED_INFO: [Element; 8] = [
    Element::new(0x01, "Name", Text, 125),
    Element::new(0x02, "Employee Affiliation", Text, 20),
    Element::new(0x04, "Expiration date", Date, 9),
    Element::new(0x05, "Agency Card Serial Number", Text, 20),
    Element::new(0x06, "Issuer Identification", FixedText, 15),
    Element::new(0x07, "Organization Affiliation (Line 1)", Text, 20).optional(),
    Element::new(0x08, "Organization Affiliation (Line 2)", Text, 20).optional(),
    edc(),
];

/// Table 19.
static DISCOVERY: [Element; 2] = [
    Element::new(0x4F, "PIV Card Application AID", Fixed, 12),
    Element::new(0x5F2F, "PIN Usage Policy", Fixed, 2),
];

/// Table 20.
static KEY_HISTORY: [Element; 4] = [
    Element::new(0xC1, "keysWithOnCardCerts", Fixed, 1),
    Element::new(0xC2, "keysWithOffCardCerts", Fixed, 1),
    Element::new(0xF3, "offCardCertURL", Variable, 118).conditional(),
    edc(),
];

/// Tables 21 to 38: the retired certificate with a footnote that says "recommended".
static RETIRED_CERT: [Element; 4] = [
    cert("Certificate").recommended(),
    CERT_INFO,
    Element::new(0x72, "MSCUID", Variable, 38).optional(),
    edc(),
];

/// Tables 39 and 40: the marker of the certificate row is a broken cross-reference.
static RETIRED_CERT_UNREAD: [Element; 4] = [
    cert("Certificate").unread(),
    CERT_INFO,
    Element::new(0x72, "MSCUID", Variable, 38).optional(),
    edc(),
];

/// Table 41.
static IRIS_IMAGES: [Element; 2] = [
    Element::new(0xBC, "Images for Iris", Variable, 7100).recommended(),
    edc(),
];

/// Table 42.
static BIT_GROUP: [Element; 3] = [
    Element::new(0x02, "Number of Fingers", Fixed, 1),
    Element::new(0x7F60, "BIT for first Finger", Variable, 28),
    Element::new(0x7F60, "BIT for second Finger", Variable, 28).optional(),
];

/// Table 43.
static SM_CERT_SIGNER: [Element; 4] = [
    cert("X.509 Certificate for Content Signing"),
    CERT_INFO,
    Element::new(0x7F21, "Intermediate CVC", Variable, 601).conditional(),
    edc(),
];

/// Table 44.
static PAIRING_CODE: [Element; 2] = [Element::new(0x99, "Pairing Code", FixedText, 8), edc()];

impl DataObject {
    /// The guaranteed minimum capacity of the on-card container, in bytes.
    ///
    /// SP 800-73-5 Part 1 Appendix A, Table 8, "Container Minimum Capacity (Bytes)": "the guaranteed
    /// minimum capacities of the on-card storage containers in bytes. Cards with larger containers may be
    /// produced and determined conformant." The figure is not the sum of the "Max. Bytes" of the
    /// elements for every object (the Fingerprints container is 4006 where its elements sum to 4000), so
    /// it is a separate fact.
    #[must_use]
    pub const fn min_capacity(self) -> u16 {
        match self {
            Self::CardCapability => 170,
            Self::Chuid => 2881,
            Self::PivAuthCert
            | Self::CardAuthCert
            | Self::SignatureCert
            | Self::KeyManagementCert => 1857,
            Self::Fingerprints => 4006,
            Self::SecurityObject => 1336,
            Self::FacialImage => 12710,
            Self::PrintedInfo => 245,
            Self::Discovery => 19,
            Self::KeyHistory => 128,
            Self::RetiredKeyManagementCert(_) => 1895,
            Self::IrisImages => 7106,
            Self::BitGroupTemplate => 65,
            Self::SecureMessagingCertSigner => 2471,
            Self::PairingCode => 12,
        }
    }

    /// The TLV elements of the container in the order of the table, with their types and "Max. Bytes".
    ///
    /// SP 800-73-5 Part 1 Appendix A, Tables 9 to 44. Compliant cards "SHALL return all TLV elements of
    /// the container in the order listed in this appendix" (the opening paragraph of Appendix A). The
    /// Discovery Object (Table 19) prints a 12-byte AID element where §3.3.2 shows `4F 0B` and an 11-byte
    /// AID; the table is reproduced as printed and [`crate::DISCOVERY_AID_LEN`] follows §3.3.2.
    #[must_use]
    pub const fn elements(self) -> &'static [Element] {
        match self {
            Self::CardCapability => &CCC,
            Self::Chuid => &CHUID,
            Self::PivAuthCert
            | Self::CardAuthCert
            | Self::SignatureCert
            | Self::KeyManagementCert => &CERT_OBJECT,
            Self::Fingerprints => &FINGERPRINTS,
            Self::SecurityObject => &SECURITY_OBJECT,
            Self::FacialImage => &FACIAL_IMAGE,
            Self::PrintedInfo => &PRINTED_INFO,
            Self::Discovery => &DISCOVERY,
            Self::KeyHistory => &KEY_HISTORY,
            Self::RetiredKeyManagementCert(slot) => {
                if slot.get() >= 19 {
                    &RETIRED_CERT_UNREAD
                } else {
                    &RETIRED_CERT
                }
            }
            Self::IrisImages => &IRIS_IMAGES,
            Self::BitGroupTemplate => &BIT_GROUP,
            Self::SecureMessagingCertSigner => &SM_CERT_SIGNER,
            Self::PairingCode => &PAIRING_CODE,
        }
    }
}
