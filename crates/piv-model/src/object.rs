//! The 36 PIV data objects: tags, container IDs, OIDs, requirement and read access.
//!
//! Every table in this module was rebuilt from `pdftotext -raw` of the PDF, because the `-layout`
//! extraction shifts cells between rows (it prints `5FC107` beside the CHUID, for example).

use crate::access::{Access, ReadAccess};
use crate::keyref::KeyRef;

/// The number of PIV Card Application data objects: seven mandatory, two conditional, 27 optional.
///
/// SP 800-73-5 Part 1 §3 (the opening paragraph) and §4.2: "the thirty-six PIV Card Application data
/// objects".
pub const DATA_OBJECT_COUNT: usize = 36;

/// A BER-TLV tag as it is carried in tag `5C` of GET DATA and PUT DATA: one, two or three bytes.
///
/// SP 800-73-5 Part 1 §4.2, Table 3 ("BER-TLV Tag"); Part 2 §3.1.2, Table 6. This is not the two-byte
/// container ID of Part 1 Table 2, which never appears in a command APDU.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ObjectTag {
    bytes: [u8; 3],
    len: u8,
}

impl ObjectTag {
    const fn one(a: u8) -> Self {
        Self {
            bytes: [a, 0, 0],
            len: 1,
        }
    }

    const fn two(a: u8, b: u8) -> Self {
        Self {
            bytes: [a, b, 0],
            len: 2,
        }
    }

    const fn three(a: u8, b: u8, c: u8) -> Self {
        Self {
            bytes: [a, b, c],
            len: 3,
        }
    }

    /// The tag bytes, exactly one to three of them.
    ///
    /// SP 800-73-5 Part 1 §4.2, Table 3.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        let (head, _) = self.bytes.split_at(self.len as usize);
        head
    }

    /// The Lc of a GET DATA command for this tag: the tag-list element is `5C L tag`, so 2 plus the tag
    /// length: 5 for the three-byte tags, 3 for `7E`, 4 for `7F61`.
    ///
    /// SP 800-73-5 Part 2 §3.1.2, footnote 6.
    #[must_use]
    pub const fn tag_list_lc(&self) -> u8 {
        2 + self.len
    }

    /// Builds a tag from one to three bytes. Returns `None` for any other length. It does not check
    /// that the tag names a PIV object; use [`DataObject::from_tag`] for that.
    ///
    /// SP 800-73-5 Part 1 §4.2, Table 3.
    #[must_use]
    pub const fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.is_empty() || b.len() > 3 {
            return None;
        }
        let mut bytes = [0u8; 3];
        let mut i = 0;
        while i < b.len() {
            bytes[i] = b[i];
            i += 1;
        }
        #[allow(clippy::cast_possible_truncation)] // b.len() is 1..=3 here
        let len = b.len() as u8;
        Some(Self { bytes, len })
    }
}

/// Whether a data object must be present.
///
/// SP 800-73-5 Part 1 §3 (seven mandatory, two conditionally mandatory, 27 optional), §3.5, Table 2
/// "M/O/C". The two conditional objects (the Digital Signature and Key Management certificates) are
/// mandatory if the cardholder has a government-issued email account at issuance.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Requirement {
    /// "M".
    Mandatory,
    /// "C".
    Conditional,
    /// "O".
    Optional,
}

/// How a GET DATA response carries the object.
///
/// SP 800-73-5 Part 2 §3.1.2: the response for `7E` (Discovery) and `7F61` (BIT Group Template) is the
/// BER-TLV of that tag itself; every other object comes back as tag `53` containing the object value.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ResponseWrapper {
    /// Wrapped in tag `53`.
    Tag53,
    /// The object is its own TLV (`7E` and `7F61`), with no `53` around it.
    OwnTag,
}

/// A retired key management slot, 1 to 20.
///
/// Slot `n` has key reference `0x81 + n` (so `82` to `95`), BER-TLV tag `5FC10C + n` (so `5FC10D` to
/// `5FC120`), container ID `0x1000 + n` and OID `2.16.840.1.101.3.7.2.16.n`. The formula is an
/// observation about the table rows, checked at both ends (slot 1 is `82`, `5FC10D`, `0x1001`; slot 20
/// is `95`, `5FC120`, `0x1014`); the standard prints the rows, not the rule.
///
/// SP 800-73-5 Part 1 Appendix A, Table 8; §5.1, Table 5.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct RetiredSlot(u8);

impl RetiredSlot {
    /// The slot for `n`, or `None` unless `1 <= n <= 20`.
    #[must_use]
    pub const fn new(n: u8) -> Option<Self> {
        if matches!(n, 1..=20) {
            Some(Self(n))
        } else {
            None
        }
    }

    /// The slot number, 1 to 20.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }

    /// The key reference of this slot, `0x81 + n`.
    ///
    /// SP 800-73-5 Part 1 §5.1, Table 5; Appendix A, Table 8.
    #[must_use]
    pub const fn key_ref(self) -> KeyRef {
        KeyRef::from_raw(0x81 + self.0)
    }
}

/// One of the PIV Card Application data objects.
///
/// SP 800-73-5 Part 1 §3 and §4.2, Table 3. The twelve fixed objects before the retired certificates
/// and the four after them are listed in the order of Table 3. The enum is `non_exhaustive` because the
/// standard reserves other values for future use.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum DataObject {
    /// Card Capability Container (Part 1 §3.1.1).
    CardCapability,
    /// Card Holder Unique Identifier (Part 1 §3.1.2).
    Chuid,
    /// X.509 Certificate for PIV Authentication, key reference `9A` (Part 1 §3.1.3).
    PivAuthCert,
    /// Cardholder Fingerprints (Part 1 §3.1.5).
    Fingerprints,
    /// Security Object (Part 1 §3.1.7).
    SecurityObject,
    /// Cardholder Facial Image (Part 1 §3.1.6).
    FacialImage,
    /// X.509 Certificate for Card Authentication, key reference `9E` (Part 1 §3.1.4).
    CardAuthCert,
    /// X.509 Certificate for Digital Signature, key reference `9C` (Part 1 §3.2.1).
    SignatureCert,
    /// X.509 Certificate for Key Management, key reference `9D` (Part 1 §3.2.2).
    KeyManagementCert,
    /// Printed Information (Part 1 §3.3.1).
    PrintedInfo,
    /// Discovery Object, tag `7E` (Part 1 §3.3.2).
    Discovery,
    /// Key History Object (Part 1 §3.3.3).
    KeyHistory,
    /// Retired X.509 Certificate for Key Management 1 to 20 (Part 1 §3.3.4).
    RetiredKeyManagementCert(RetiredSlot),
    /// Cardholder Iris Images (Part 1 §3.3.5).
    IrisImages,
    /// Biometric Information Templates Group Template, tag `7F61` (Part 1 §3.3.6).
    BitGroupTemplate,
    /// Secure Messaging Certificate Signer (Part 1 §3.3.7).
    SecureMessagingCertSigner,
    /// Pairing Code Reference Data Container (Part 1 §3.3.8).
    PairingCode,
}

struct Row {
    tag: ObjectTag,
    container: u16,
    oid: &'static str,
    requirement: Requirement,
    access: ReadAccess,
    wrapper: ResponseWrapper,
    name: &'static str,
}

const fn acc(contact: Access, contactless: Access) -> ReadAccess {
    ReadAccess {
        contact,
        contactless,
    }
}

const fn row(
    tag: ObjectTag,
    container: u16,
    oid: &'static str,
    requirement: Requirement,
    access: ReadAccess,
    name: &'static str,
) -> Row {
    Row {
        tag,
        container,
        oid,
        requirement,
        access,
        wrapper: ResponseWrapper::Tag53,
        name,
    }
}

macro_rules! retired {
    ($n:literal, $t:literal, $c:literal) => {
        row(
            ObjectTag::three(0x5F, 0xC1, $t),
            $c,
            concat!("2.16.840.1.101.3.7.2.16.", $n),
            Requirement::Optional,
            acc(Access::Always, Access::Vci),
            concat!("Retired X.509 Certificate for Key Management ", $n),
        )
    };
}

use Access::{Always, Pin, PinOrOcc, Vci, VciAndPin, VciAndPinOrOcc};
use Requirement::{Conditional, Mandatory, Optional};

/// Part 1 Table 3 (tag, OID, M/O/C) joined with Table 2 (container ID, read access) in the order of
/// Table 3. Indexed by [`DataObject::index`].
const ROWS: [Row; DATA_OBJECT_COUNT] = [
    row(
        ObjectTag::three(0x5F, 0xC1, 0x07),
        0xDB00,
        "2.16.840.1.101.3.7.1.219.0",
        Mandatory,
        acc(Always, Vci),
        "Card Capability Container",
    ),
    row(
        ObjectTag::three(0x5F, 0xC1, 0x02),
        0x3000,
        "2.16.840.1.101.3.7.2.48.0",
        Mandatory,
        acc(Always, Always),
        "Card Holder Unique Identifier",
    ),
    row(
        ObjectTag::three(0x5F, 0xC1, 0x05),
        0x0101,
        "2.16.840.1.101.3.7.2.1.1",
        Mandatory,
        acc(Always, Vci),
        "X.509 Certificate for PIV Authentication",
    ),
    row(
        ObjectTag::three(0x5F, 0xC1, 0x03),
        0x6010,
        "2.16.840.1.101.3.7.2.96.16",
        Mandatory,
        acc(Pin, VciAndPin),
        "Cardholder Fingerprints",
    ),
    row(
        ObjectTag::three(0x5F, 0xC1, 0x06),
        0x9000,
        "2.16.840.1.101.3.7.2.144.0",
        Mandatory,
        acc(Always, Vci),
        "Security Object",
    ),
    row(
        ObjectTag::three(0x5F, 0xC1, 0x08),
        0x6030,
        "2.16.840.1.101.3.7.2.96.48",
        Mandatory,
        acc(Pin, VciAndPin),
        "Cardholder Facial Image",
    ),
    row(
        ObjectTag::three(0x5F, 0xC1, 0x01),
        0x0500,
        "2.16.840.1.101.3.7.2.5.0",
        Mandatory,
        acc(Always, Always),
        "X.509 Certificate for Card Authentication",
    ),
    row(
        ObjectTag::three(0x5F, 0xC1, 0x0A),
        0x0100,
        "2.16.840.1.101.3.7.2.1.0",
        Conditional,
        acc(Always, Vci),
        "X.509 Certificate for Digital Signature",
    ),
    row(
        ObjectTag::three(0x5F, 0xC1, 0x0B),
        0x0102,
        "2.16.840.1.101.3.7.2.1.2",
        Conditional,
        acc(Always, Vci),
        "X.509 Certificate for Key Management",
    ),
    row(
        ObjectTag::three(0x5F, 0xC1, 0x09),
        0x3001,
        "2.16.840.1.101.3.7.2.48.1",
        Optional,
        acc(PinOrOcc, VciAndPinOrOcc),
        "Printed Information",
    ),
    Row {
        tag: ObjectTag::one(0x7E),
        container: 0x6050,
        oid: "2.16.840.1.101.3.7.2.96.80",
        requirement: Optional,
        access: acc(Always, Always),
        wrapper: ResponseWrapper::OwnTag,
        name: "Discovery Object",
    },
    row(
        ObjectTag::three(0x5F, 0xC1, 0x0C),
        0x6060,
        "2.16.840.1.101.3.7.2.96.96",
        Optional,
        acc(Always, Vci),
        "Key History Object",
    ),
    retired!(1, 0x0D, 0x1001),
    retired!(2, 0x0E, 0x1002),
    retired!(3, 0x0F, 0x1003),
    retired!(4, 0x10, 0x1004),
    retired!(5, 0x11, 0x1005),
    retired!(6, 0x12, 0x1006),
    retired!(7, 0x13, 0x1007),
    retired!(8, 0x14, 0x1008),
    retired!(9, 0x15, 0x1009),
    retired!(10, 0x16, 0x100A),
    retired!(11, 0x17, 0x100B),
    retired!(12, 0x18, 0x100C),
    retired!(13, 0x19, 0x100D),
    retired!(14, 0x1A, 0x100E),
    retired!(15, 0x1B, 0x100F),
    retired!(16, 0x1C, 0x1010),
    retired!(17, 0x1D, 0x1011),
    retired!(18, 0x1E, 0x1012),
    retired!(19, 0x1F, 0x1013),
    retired!(20, 0x20, 0x1014),
    row(
        ObjectTag::three(0x5F, 0xC1, 0x21),
        0x1015,
        "2.16.840.1.101.3.7.2.16.21",
        Optional,
        acc(Pin, VciAndPin),
        "Cardholder Iris Images",
    ),
    Row {
        tag: ObjectTag::two(0x7F, 0x61),
        container: 0x1016,
        oid: "2.16.840.1.101.3.7.2.16.22",
        requirement: Optional,
        access: acc(Always, Always),
        wrapper: ResponseWrapper::OwnTag,
        name: "Biometric Information Templates Group Template",
    },
    row(
        ObjectTag::three(0x5F, 0xC1, 0x22),
        0x1017,
        "2.16.840.1.101.3.7.2.16.23",
        Optional,
        acc(Always, Always),
        "Secure Messaging Certificate Signer",
    ),
    row(
        ObjectTag::three(0x5F, 0xC1, 0x23),
        0x1018,
        "2.16.840.1.101.3.7.2.16.24",
        Optional,
        acc(PinOrOcc, VciAndPinOrOcc),
        "Pairing Code Reference Data Container",
    ),
];

impl DataObject {
    /// All 36 objects, in the order of Part 1 Table 3 (the retired certificates 1 to 20 sit between the
    /// Key History Object and the Iris Images).
    ///
    /// SP 800-73-5 Part 1 §4.2, Table 3.
    pub const ALL: [DataObject; DATA_OBJECT_COUNT] = {
        let mut all = [DataObject::CardCapability; DATA_OBJECT_COUNT];
        let mut i = 0;
        while i < DATA_OBJECT_COUNT {
            all[i] = DataObject::from_index(i);
            i += 1;
        }
        all
    };

    /// The position in [`DataObject::ALL`].
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::CardCapability => 0,
            Self::Chuid => 1,
            Self::PivAuthCert => 2,
            Self::Fingerprints => 3,
            Self::SecurityObject => 4,
            Self::FacialImage => 5,
            Self::CardAuthCert => 6,
            Self::SignatureCert => 7,
            Self::KeyManagementCert => 8,
            Self::PrintedInfo => 9,
            Self::Discovery => 10,
            Self::KeyHistory => 11,
            Self::RetiredKeyManagementCert(slot) => 11 + slot.0 as usize,
            Self::IrisImages => 32,
            Self::BitGroupTemplate => 33,
            Self::SecureMessagingCertSigner => 34,
            Self::PairingCode => 35,
        }
    }

    const fn from_index(i: usize) -> Self {
        match i {
            0 => Self::CardCapability,
            1 => Self::Chuid,
            2 => Self::PivAuthCert,
            3 => Self::Fingerprints,
            4 => Self::SecurityObject,
            5 => Self::FacialImage,
            6 => Self::CardAuthCert,
            7 => Self::SignatureCert,
            8 => Self::KeyManagementCert,
            9 => Self::PrintedInfo,
            10 => Self::Discovery,
            11 => Self::KeyHistory,
            #[allow(clippy::cast_possible_truncation)] // i is 12..=31 here
            12..=31 => Self::RetiredKeyManagementCert(RetiredSlot((i - 11) as u8)),
            32 => Self::IrisImages,
            33 => Self::BitGroupTemplate,
            34 => Self::SecureMessagingCertSigner,
            _ => Self::PairingCode,
        }
    }

    const fn row(self) -> &'static Row {
        &ROWS[self.index()]
    }

    /// The BER-TLV tag used in GET DATA and PUT DATA.
    ///
    /// SP 800-73-5 Part 1 §4.2, Table 3 and Appendix A, Table 8. The Card Holder Unique Identifier is
    /// `5FC102` (Part 1 §4.3 says so in words) and the Card Authentication certificate is `5FC101`.
    #[must_use]
    pub const fn tag(self) -> ObjectTag {
        self.row().tag
    }

    /// The object whose tag is `t`, or `None`.
    ///
    /// SP 800-73-5 Part 1 §4.2, Table 3.
    #[must_use]
    pub const fn from_tag(t: &[u8]) -> Option<Self> {
        let mut i = 0;
        while i < DATA_OBJECT_COUNT {
            let own = ROWS[i].tag.as_bytes();
            if own.len() == t.len() {
                let mut j = 0;
                let mut same = true;
                while j < t.len() {
                    if own[j] != t[j] {
                        same = false;
                    }
                    j += 1;
                }
                if same {
                    return Some(Self::from_index(i));
                }
            }
            i += 1;
        }
        None
    }

    /// The two-byte container ID of the data model. It is the key the Security Object and the CCC refer
    /// to and never appears in a command APDU.
    ///
    /// SP 800-73-5 Part 1 §3.5, Table 2 and Appendix A, Table 8.
    #[must_use]
    pub const fn container_id(self) -> u16 {
        self.row().container
    }

    /// The ASN.1 object identifier as a dot-delimited string, as used on the client API.
    ///
    /// SP 800-73-5 Part 1 §4.2, Table 3. The OIDs of the Iris Images, BIT Group Template, Secure
    /// Messaging Certificate Signer and Pairing Code objects (`2.16.840.1.101.3.7.2.16.21` to `.24`)
    /// were read from their rows of the raw text of Table 3. The CCC is the only object under arc
    /// `7.1`; all others are under `7.2`.
    #[must_use]
    pub const fn oid(self) -> &'static str {
        self.row().oid
    }

    /// Mandatory, conditional or optional.
    ///
    /// SP 800-73-5 Part 1 §3, §3.5, Table 2 and §4.2, Table 3.
    #[must_use]
    pub const fn requirement(self) -> Requirement {
        self.row().requirement
    }

    /// The read access rule on the contact and contactless interfaces.
    ///
    /// SP 800-73-5 Part 1 §3.5, Table 2 and Appendix A, Table 8.
    #[must_use]
    pub const fn read_access(self) -> ReadAccess {
        self.row().access
    }

    /// Whether a GET DATA response wraps the object in tag `53` or returns it under its own tag.
    ///
    /// SP 800-73-5 Part 2 §3.1.2.
    #[must_use]
    pub const fn response_wrapper(self) -> ResponseWrapper {
        self.row().wrapper
    }

    /// For a certificate object, the key reference of the key it certifies: `9A` for the PIV
    /// Authentication certificate (`5FC105`), `9C` for Digital Signature (`5FC10A`), `9D` for Key
    /// Management (`5FC10B`), `9E` for Card Authentication (`5FC101`) and `82` to `95` for the retired
    /// certificates. `None` for every other object.
    ///
    /// SP 800-73-5 Part 1 Appendix A, Table 8, whose row names carry the key reference.
    #[must_use]
    pub const fn certificate_slot(self) -> Option<KeyRef> {
        match self {
            Self::PivAuthCert => Some(KeyRef::PIV_AUTH),
            Self::SignatureCert => Some(KeyRef::SIGNATURE),
            Self::KeyManagementCert => Some(KeyRef::KEY_MANAGEMENT),
            Self::CardAuthCert => Some(KeyRef::CARD_AUTH),
            Self::RetiredKeyManagementCert(slot) => Some(slot.key_ref()),
            _ => None,
        }
    }

    /// The name used in Part 1 Table 3.
    ///
    /// SP 800-73-5 Part 1 §4.2, Table 3.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.row().name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_and_from_index_round_trip() {
        for (i, o) in DataObject::ALL.iter().enumerate() {
            assert_eq!(o.index(), i);
            assert_eq!(DataObject::from_index(i), *o);
        }
    }

    #[test]
    fn tag_bytes_have_the_declared_length() {
        assert_eq!(DataObject::Chuid.tag().as_bytes(), &[0x5F, 0xC1, 0x02]);
        assert_eq!(DataObject::Discovery.tag().as_bytes(), &[0x7E]);
        assert_eq!(DataObject::BitGroupTemplate.tag().as_bytes(), &[0x7F, 0x61]);
    }

    #[test]
    fn object_tag_from_bytes_bounds() {
        assert!(ObjectTag::from_bytes(&[]).is_none());
        assert!(ObjectTag::from_bytes(&[1, 2, 3, 4]).is_none());
        assert_eq!(
            ObjectTag::from_bytes(&[0x7F, 0x61]).map(|t| t.tag_list_lc()),
            Some(4)
        );
    }

    #[test]
    fn from_tag_does_not_confuse_prefixes() {
        // 7E is a one-byte tag; 7E 00 00 is not an object.
        assert_eq!(DataObject::from_tag(&[0x7E]), Some(DataObject::Discovery));
        assert_eq!(DataObject::from_tag(&[0x7E, 0x00, 0x00]), None);
        assert_eq!(DataObject::from_tag(&[0x5F, 0xC1]), None);
    }

    #[test]
    fn retired_slot_bounds() {
        assert!(RetiredSlot::new(0).is_none());
        assert!(RetiredSlot::new(21).is_none());
        assert_eq!(RetiredSlot::new(1).map(RetiredSlot::get), Some(1));
        assert_eq!(RetiredSlot::new(20).map(RetiredSlot::get), Some(20));
    }
}
