//! The applet state machine.

use apdu_core::{Command, Error, Response, StatusWord};
use piv_model::{
    Access, DataObject, PIV_AID, PIV_AID_TRUNCATED, PIV_RID, ResponseWrapper,
    StatusWord as PivStatus, header,
};

/// The longest value a configured object may have, so that `53 L value` plus `SW1 SW2` fits one short
/// response of 256 data bytes. There is no GET RESPONSE buffer in this rung (see the design note).
pub const MAX_OBJECT_VALUE_LEN: usize = 250;

/// The length of the application property template this applet returns: `61 16`, `4F 0B` and the 11-byte
/// AID, `79 07`, `4F 05` and the 5-byte RID.
pub const APT_LEN: usize = 24;

/// The largest response APDU this applet writes: 256 data bytes and the status word. A caller's output buffer
/// of this size never causes [`apdu_core::Error::BufferTooSmall`].
pub const MAX_RESPONSE_LEN: usize = 258;

/// Interindustry status words that SP 800-73-5 does not define; each is read from ISO/IEC 7816-3:2006
/// §12.2.1 unless the doc says otherwise.
mod iso {
    use apdu_core::StatusWord;

    /// `67 00`: wrong length. ISO/IEC 7816-3:2006 §12.2.1, Table 14.
    pub const WRONG_LENGTH: StatusWord = StatusWord(0x6700);
    /// `6D 00`: invalid or not supported instruction code. ISO/IEC 7816-3:2006 §12.2.1, Table 14.
    pub const INS_NOT_SUPPORTED: StatusWord = StatusWord(0x6D00);
    /// `6E 00`: class not supported. Not in ISO/IEC 7816-3:2006 §12.2.1; listed in ISO/IEC 7816-4:2005
    /// §5.1.3, Table 5, read from a local PDF whose identity with `apdu-core`'s copy is unproven (the
    /// ROADMAP row is `[unread]`).
    pub const CLA_NOT_SUPPORTED: StatusWord = StatusWord(0x6E00);
}

/// The configured value of an object was longer than [`MAX_OBJECT_VALUE_LEN`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectTooLong {
    /// The length given.
    pub len: usize,
    /// The longest accepted, [`MAX_OBJECT_VALUE_LEN`].
    pub max: usize,
}

/// The PIV Card Application as a pure state machine.
///
/// The applet owns no I/O: [`PivApplet::process`] takes one command APDU and writes one response APDU. Its
/// only state is whether the application is currently selected. The objects it can serve are borrowed from
/// the caller: a CHUID value ([`PivApplet::with_chuid`]) and a list of objects that exist but are empty
/// ([`PivApplet::with_empty_objects`]).
///
/// SP 800-73-5 Part 2 §3 (the command interface), §3.1.1 (SELECT), §3.1.2 (GET DATA).
#[derive(Clone, Copy, Debug)]
pub struct PivApplet<'a> {
    selected: bool,
    chuid: Option<&'a [u8]>,
    empty: &'a [DataObject],
}

impl Default for PivApplet<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> PivApplet<'a> {
    /// An applet that is not selected and holds no object.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            selected: false,
            chuid: None,
            empty: &[],
        }
    }

    /// Gives the CHUID object (`5FC102`) the value `value`; GET DATA returns it as `53 L value`.
    ///
    /// SP 800-73-5 Part 1 §4.2, Table 3 (the tag) and Part 2 §3.1.2 (tag `53` around the value). The
    /// content of a real CHUID (FASC-N, GUID, expiry, signature) is Part 1 §3.1.2 and is not checked here.
    ///
    /// # Errors
    ///
    /// [`ObjectTooLong`] if `value` is longer than [`MAX_OBJECT_VALUE_LEN`].
    pub const fn with_chuid(mut self, value: &'a [u8]) -> Result<Self, ObjectTooLong> {
        if value.len() > MAX_OBJECT_VALUE_LEN {
            return Err(ObjectTooLong {
                len: value.len(),
                max: MAX_OBJECT_VALUE_LEN,
            });
        }
        self.chuid = Some(value);
        Ok(self)
    }

    /// Declares the objects that exist with no value: GET DATA returns `53 00` for each.
    ///
    /// SP 800-73-5 Part 1 §4.1.1 ("created but not used SHALL be set to zero-length value") and Part 2
    /// §3.1.2. Objects that are not wrapped in tag `53` (Discovery, BIT Group Template) are ignored: their
    /// empty form is not stated by the standard.
    #[must_use]
    pub const fn with_empty_objects(mut self, objects: &'a [DataObject]) -> Self {
        self.empty = objects;
        self
    }

    /// Whether the PIV Card Application is the currently selected application.
    #[must_use]
    pub const fn is_selected(&self) -> bool {
        self.selected
    }

    /// Returns to the state after a card reset: nothing selected.
    pub const fn reset(&mut self) {
        self.selected = false;
    }

    /// Answers one command APDU. The response APDU, data then `SW1 SW2`, is written to the start of `out`
    /// and its length returned. A refusal is a response with a status word, not an error.
    ///
    /// `out` of [`MAX_RESPONSE_LEN`] bytes is always enough.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `out` cannot hold the response; nothing is written and the state is
    /// unchanged.
    pub fn process(&mut self, command: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let Ok((cmd, _form)) = Command::parse(command) else {
            return refuse(iso::WRONG_LENGTH, out);
        };
        let Some(known) = piv_command(cmd.ins) else {
            return refuse(iso::INS_NOT_SUPPORTED, out);
        };
        if cmd.cla == header::CLA_SM || cmd.cla == header::CLA_SM_CHAINING {
            // Part 2 §4.2.7: "'68 82' - Secure messaging not supported".
            return refuse(StatusWord(PivStatus::SM_NOT_SUPPORTED.0), out);
        }
        if !known.cla_values().contains(&cmd.cla) {
            return refuse(iso::CLA_NOT_SUPPORTED, out);
        }
        match known {
            piv_model::Command::Select => self.select(&cmd, out),
            piv_model::Command::GetData => self.get_data(&cmd, out),
            // Part 2 §3.2 and §3.3 commands arrive in later rungs. `6A 81` is in the response tables of
            // §3.2.1, §3.2.2, §3.2.3, §3.3.1 and §3.3.2 and in Part 1 Table 7; the table of §3.2.4 does
            // not list it.
            _ => refuse(StatusWord(PivStatus::FUNCTION_NOT_SUPPORTED.0), out),
        }
    }

    /// SELECT, SP 800-73-5 Part 2 §3.1.1.
    fn select(&mut self, cmd: &Command<'_>, out: &mut [u8]) -> Result<usize, Error> {
        let aid_matches = cmd.p1 == 0x04
            && cmd.p2 == 0x00
            && (cmd.data == PIV_AID.as_slice() || cmd.data == PIV_AID_TRUNCATED.as_slice());
        if !aid_matches {
            // Part 2 §3.1.1: an AID that is not the PIV application leaves the selection and every
            // security status indicator unchanged when PIV is selected; the only other word of the
            // table is `6A 82`, "application not found". A wrong P1 or P2 is answered the same way:
            // the table lists no word for it.
            return refuse(StatusWord(PivStatus::NOT_FOUND.0), out);
        }
        let apt = application_property_template();
        let len = answer(&apt, cmd.le, out)?;
        // The selection takes effect only when the card completes the command: a `6C xx` answer
        // means "not processed" and a buffer that is too small is an error.
        if out[..len].ends_with(&StatusWord::SUCCESS.to_bytes()) {
            self.selected = true;
        }
        Ok(len)
    }

    /// GET DATA, SP 800-73-5 Part 2 §3.1.2.
    fn get_data(&self, cmd: &Command<'_>, out: &mut [u8]) -> Result<usize, Error> {
        if !self.selected {
            // Part 2 defines no word for a command to an unselected application; `6A 82` is the
            // "not found" word of the SELECT and GET DATA tables.
            return refuse(StatusWord(PivStatus::NOT_FOUND.0), out);
        }
        if cmd.p1 != 0x3F || cmd.p2 != 0xFF {
            // Part 2 §3.1.2 syntax: P1 `3F`, P2 `FF`. The table lists no word for another value; Part 1
            // Table 7 gives `6A 86`.
            return refuse(StatusWord(PivStatus::INCORRECT_P1_P2.0), out);
        }
        let Some(tag) = tag_list_tag(cmd.data) else {
            // Part 2 §3.1.2 Table 6: the data field is the tag list `5C`. The table lists no word for
            // a malformed one; Part 1 Table 7 gives `6A 80`.
            return refuse(StatusWord(PivStatus::INCORRECT_COMMAND_DATA.0), out);
        };
        let object = DataObject::from_tag(tag);
        let value = match object {
            Some(DataObject::Chuid) if self.chuid.is_some() => self.chuid,
            Some(o) if self.empty.contains(&o) => Some(&[][..]),
            _ => None,
        };
        let (Some(object), Some(value)) = (object, value) else {
            return refuse(StatusWord(PivStatus::NOT_FOUND.0), out);
        };
        if object.response_wrapper() != ResponseWrapper::Tag53 {
            return refuse(StatusWord(PivStatus::NOT_FOUND.0), out);
        }
        if object.read_access().contact != Access::Always {
            return refuse(StatusWord(PivStatus::SECURITY_STATUS_NOT_SATISFIED.0), out);
        }
        let mut tlv = [0u8; MAX_OBJECT_VALUE_LEN + 3];
        let len = wrap_53(value, &mut tlv);
        answer(&tlv[..len], cmd.le, out)
    }
}

/// The PIV command of an instruction byte, or `None` for any other.
fn piv_command(ins: u8) -> Option<piv_model::Command> {
    use piv_model::Command as C;
    [
        C::Select,
        C::GetData,
        C::Verify,
        C::ChangeReferenceData,
        C::ResetRetryCounter,
        C::GeneralAuthenticate,
        C::PutData,
        C::GenerateKeyPair,
    ]
    .into_iter()
    .find(|c| c.ins() == ins)
}

/// The tag in a data field that is exactly `5C L tag` with one to three tag bytes.
///
/// SP 800-73-5 Part 2 §3.1.2, Table 6 and footnote 6 (Lc is `05` for a three-byte tag, `03` for `7E`, `04`
/// for `7F61`).
fn tag_list_tag(data: &[u8]) -> Option<&[u8]> {
    let [0x5C, len, tag @ ..] = data else {
        return None;
    };
    (usize::from(*len) == tag.len() && (1..=3).contains(&tag.len())).then_some(tag)
}

/// Writes `53 L value` into `out` and returns its length. BER length: one byte below 128, `81 L` above.
///
/// SP 800-73-5 Part 2 §3.1.2 (tag `53` containing the value). `out` must hold `value.len() + 3` bytes.
fn wrap_53(value: &[u8], out: &mut [u8]) -> usize {
    out[0] = 0x53;
    let head = if value.len() < 0x80 {
        out[1] = u8::try_from(value.len()).unwrap_or(0);
        2
    } else {
        out[1] = 0x81;
        out[2] = u8::try_from(value.len()).unwrap_or(0);
        3
    };
    out[head..head + value.len()].copy_from_slice(value);
    head + value.len()
}

/// The application property template of SP 800-73-5 Part 2 §3.1.1, Table 3: tag `61` holding `4F` (the
/// complete AID) and `79` (the coexistent tag allocation authority template, Table 4, holding `4F`).
///
/// UNVERIFIED: the value of the inner `4F` of tag `79`. Table 4 says only "See Sec. 2.2, Part 1"; this
/// applet writes the RID (`A0 00 00 03 08`), which is the part of the AID that identifies the authority.
/// Tags `50`, `5F50` and `AC` are optional or conditional and are not returned.
fn application_property_template() -> [u8; APT_LEN] {
    let mut apt = [0u8; APT_LEN];
    apt[0] = 0x61;
    apt[1] = 22;
    apt[2] = 0x4F;
    apt[3] = 11;
    apt[4..15].copy_from_slice(&PIV_AID);
    apt[15] = 0x79;
    apt[16] = 7;
    apt[17] = 0x4F;
    apt[18] = 5;
    apt[19..24].copy_from_slice(&PIV_RID);
    apt
}

/// Writes a response with `data` and `9000`, unless the command's Le is smaller than the data: then the
/// card answers `6C xx` with the exact length and no data.
///
/// ISO/IEC 7816-3:2006 §12.2.1, Table 14 (`6C XY`: wrong Le, SW2 is the exact number of available bytes).
/// SP 800-73-5 Part 2 itself never uses `6C xx` and always gives Le `00`.
fn answer(data: &[u8], le: Option<u32>, out: &mut [u8]) -> Result<usize, Error> {
    if le.is_some_and(|le| (le as usize) < data.len()) {
        let exact = u8::try_from(data.len()).unwrap_or(0xFF);
        return refuse(StatusWord::new(0x6C, exact), out);
    }
    Response::encode_into(data, StatusWord::SUCCESS, out)
}

/// Writes a response that is only a status word.
fn refuse(status: StatusWord, out: &mut [u8]) -> Result<usize, Error> {
    Response::encode_into(&[], status, out)
}
