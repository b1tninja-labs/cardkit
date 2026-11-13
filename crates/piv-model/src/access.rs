//! Security conditions for use: the access-rule vocabulary of Part 1 Tables 2, 4, 5 and 8.

/// One security condition for reading an object or using a key over one interface.
///
/// SP 800-73-5 Part 1 §3.5, Table 2 (data objects), §5.1, Table 4 (authentication data references) and
/// Table 5 (key references). `Vci` is the virtual contact interface of Part 1 §5.5 as defined in the
/// footnote to Table 2: the command is submitted over secure messaging, the Discovery Object is present,
/// bit 4 of the first PIN Usage Policy byte is one, and the pairing code has been verified or bit 3 of
/// that byte is one. `Sm` is "secure messaging".
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Access {
    /// "Always": no authentication is needed.
    Always,
    /// "Never": the object or key is not available on this interface (Table 5 contactless for `9B`,
    /// Table 4 contactless for `81`).
    Never,
    /// "PIN".
    Pin,
    /// "PIN or OCC".
    PinOrOcc,
    /// "PIN Always or OCC Always" (Table 5, key `9C`): each use is re-authenticated.
    PinAlwaysOrOccAlways,
    /// "VCI".
    Vci,
    /// "VCI and PIN".
    VciAndPin,
    /// "VCI and (PIN or OCC)".
    VciAndPinOrOcc,
    /// "VCI and (PIN Always or OCC Always)" (Table 5, key `9C`).
    VciAndPinAlwaysOrOccAlways,
    /// "SM": secure messaging (Table 4 contactless for the OCC references and the pairing code).
    SecureMessaging,
}

/// The read access of a data object on both interfaces.
///
/// SP 800-73-5 Part 1 §3.5, Table 2 and Appendix A, Table 8.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ReadAccess {
    /// The access rule over the contact interface.
    pub contact: Access,
    /// The access rule over the contactless interface.
    pub contactless: Access,
}
