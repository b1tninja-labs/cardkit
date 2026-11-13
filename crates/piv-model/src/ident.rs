//! The application identifier and a few data-model constants.

/// The NIST registered application provider identifier (RID).
///
/// SP 800-73-5 Part 1 §2.2: "the NIST RID ('A0 00 00 03 08')".
pub const PIV_RID: [u8; 5] = [0xA0, 0x00, 0x00, 0x03, 0x08];

/// The full PIV Card Application AID, `A0 00 00 03 08 00 00 10 00 01 00`: the RID, the application
/// portion of the PIX (`00 00 10 00`) and the version portion (`01 00`).
///
/// SP 800-73-5 Part 1 §2.2. Part 2 §3.1.1 only refers to that section. The same 11 bytes appear in the
/// Discovery Object, tag `4F` (Part 1 §3.3.2).
pub const PIV_AID: [u8; 11] = [
    0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
];

/// The right-truncated AID, `A0 00 00 03 08 00 00 10 00` (the AID without the two-byte version), which
/// SELECT may use instead of the full AID.
///
/// SP 800-73-5 Part 1 §2.2; SP 800-73-5 Part 2 §3.1.1.
pub const PIV_AID_TRUNCATED: [u8; 9] = [0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00];

/// The length byte of the `4F` element in the Discovery Object: `4F 0B` followed by [`PIV_AID`]. Part 1
/// Table 19 prints "Max. Bytes 12" for the element; Part 1 §3.3.2 shows `4F 0B`. The standard is
/// inconsistent and this crate follows the 11-byte encoding of §3.3.2.
///
/// SP 800-73-5 Part 1 §3.3.2, Table 19.
pub const DISCOVERY_AID_LEN: u8 = 0x0B;

/// The PIV data model number, carried in the CCC (tag `F5`).
///
/// SP 800-73-5 Part 1 §3.1.1 and Appendix A: "The PIV data model number is 0x10".
pub const DATA_MODEL_NUMBER: u8 = 0x10;

/// The PIV data model version number.
///
/// SP 800-73-5 Part 1 Appendix A: "the data model version number is 0x01".
pub const DATA_MODEL_VERSION: u8 = 0x01;

/// The encoding of a data object that exists but holds no value: tag `53`, length 0.
///
/// This is derived, not quoted. SP 800-73-5 Part 1 §4.1.1 says that before issuance "data objects that
/// are created but not used SHALL be set to zero-length value"; Part 2 §3.1.2 says a GET DATA response
/// is tag `53` containing the object value. Only the pre-issuance case is covered by the standard. A
/// data object that does not exist at all is status word `6A 82`, not this value.
pub const EMPTY_DATA_OBJECT: [u8; 2] = [0x53, 0x00];
