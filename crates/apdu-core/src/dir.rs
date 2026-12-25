//! EF.DIR: application templates and the commands that read EF.DIR or EF.ATR and select an application.
//!
//! Source: ISO/IEC 7816-4:2005 §8.2.1.1 (EF.DIR "contains a set of application templates and / or application
//! identifier data objects, in any order"), §8.2.1.3 (the application template, tag `61`, and Table 91), §8.2.1.4,
//! §8.2.2.2 and §8.2.2.3 (application selection), §8.3 (selection by path) and §8.4 (data retrieval). Read from
//! the PDF with `pdftotext -raw`, where Table 91 prints one row per line. Nothing here transmits a command.

use core::fmt;

use crate::Command;
use crate::historical::DirAtrAccess;
use crate::tlv::{Tlv, TlvError, tlv_objects};

/// Tag `61`, the application template.
///
/// Source: ISO/IEC 7816-4:2005 §8.2.1.3.
pub const TAG_APPLICATION_TEMPLATE: u32 = 0x61;
/// Tag `4F`, the application identifier (Table 91).
pub const TAG_APPLICATION_IDENTIFIER: u32 = 0x4F;
/// Tag `50`, the application label (Table 91, §8.2.1.4).
pub const TAG_APPLICATION_LABEL: u32 = 0x50;
/// Tag `51`, the file reference (Table 91, §5.3.1.2).
pub const TAG_FILE_REFERENCE: u32 = 0x51;
/// Tag `52`, a command APDU to perform (Table 91).
pub const TAG_COMMAND_APDU: u32 = 0x52;
/// Tag `5F50`, the uniform resource locator (Table 91, §8.2.1.4).
pub const TAG_URL: u32 = 0x5F50;

/// An application identifier "consists of up to sixteen bytes", the first of which names its category.
///
/// Source: ISO/IEC 7816-4:2005 §8.2.1.2.
const AID_MAX_LEN: usize = 16;

fn checked_aid(value: &[u8]) -> Result<&[u8], DirError> {
    if value.is_empty() || value.len() > AID_MAX_LEN {
        return Err(DirError::AidLength(value.len()));
    }
    Ok(value)
}

/// Why an application template or a bare application identifier did not read.
///
/// Source: ISO/IEC 7816-4:2005 §8.2.1.2, §8.2.1.3 ("shall contain one and only one application identifier").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirError {
    /// The BER-TLV inside is malformed.
    Tlv(TlvError),
    /// The object is not tag `61`.
    NotATemplate(u32),
    /// No application identifier (tag `4F`) at the template's top level.
    NoApplicationIdentifier,
    /// More than one application identifier at the template's top level.
    SeveralApplicationIdentifiers,
    /// An application identifier of this many bytes, not 1 to 16.
    AidLength(usize),
}

impl fmt::Display for DirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Tlv(e) => write!(f, "application template: {e}"),
            Self::NotATemplate(t) => write!(f, "tag {t:02X} is not an application template"),
            Self::NoApplicationIdentifier => {
                f.write_str("application template without an application identifier")
            }
            Self::SeveralApplicationIdentifiers => {
                f.write_str("application template with more than one application identifier")
            }
            Self::AidLength(n) => write!(f, "application identifier of {n} bytes, not 1 to 16"),
        }
    }
}

impl core::error::Error for DirError {}

impl From<TlvError> for DirError {
    fn from(e: TlvError) -> Self {
        Self::Tlv(e)
    }
}

/// How the template says the application is to be selected.
///
/// Source: ISO/IEC 7816-4:2005 §8.2.2.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppSelection<'a> {
    /// Neither a file reference nor a command: select with the AID as DF name (§8.2.2.2).
    DfName,
    /// A file reference of two or more bytes: select by path (§8.3).
    Path(&'a [u8]),
    /// One or more command APDUs (tag `52`) to perform in the order presented.
    Commands,
}

/// Why a template gives no selection rule.
///
/// Source: ISO/IEC 7816-4:2005 §8.2.2.3 states three cases only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionError {
    /// A file reference of zero or one byte: none of the three cases covers it.
    ShortFileReference,
    /// A file reference of two or more bytes and a command APDU together: the text does not say which wins.
    PathAndCommands,
}

/// An application template (tag `61`): one application identifier and the optional objects of Table 91.
///
/// Source: ISO/IEC 7816-4:2005 §8.2.1.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApplicationTemplate<'a> {
    aid: &'a [u8],
    content: &'a [u8],
}

impl<'a> ApplicationTemplate<'a> {
    /// Reads the value field of a tag `61` object.
    ///
    /// # Errors
    ///
    /// [`DirError`] for malformed BER-TLV, for a number of application identifiers other than one, or for one
    /// that is not 1 to 16 bytes.
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.2.1.2, §8.2.1.3.
    pub fn from_value(content: &'a [u8]) -> Result<Self, DirError> {
        let mut aid = None;
        for object in tlv_objects(content) {
            let object = object?;
            if object.tag == TAG_APPLICATION_IDENTIFIER {
                if aid.is_some() {
                    return Err(DirError::SeveralApplicationIdentifiers);
                }
                aid = Some(checked_aid(object.value)?);
            }
        }
        Ok(Self {
            aid: aid.ok_or(DirError::NoApplicationIdentifier)?,
            content,
        })
    }

    /// Reads a tag `61` object.
    ///
    /// # Errors
    ///
    /// [`DirError::NotATemplate`] for another tag, else as [`ApplicationTemplate::from_value`].
    pub fn from_tlv(tlv: Tlv<'a>) -> Result<Self, DirError> {
        if tlv.tag != TAG_APPLICATION_TEMPLATE {
            return Err(DirError::NotATemplate(tlv.tag));
        }
        Self::from_value(tlv.value)
    }

    /// The application identifier (tag `4F`), raw.
    #[must_use]
    pub const fn aid(&self) -> &'a [u8] {
        self.aid
    }

    fn first(&self, tag: u32) -> Option<&'a [u8]> {
        tlv_objects(self.content)
            .map_while(Result::ok)
            .find(|t| t.tag == tag)
            .map(|t| t.value)
    }

    /// The application label (tag `50`): "not defined in ISO/IEC 7816", meant for the man-machine interface.
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.2.1.4.
    #[must_use]
    pub fn label(&self) -> Option<&'a [u8]> {
        self.first(TAG_APPLICATION_LABEL)
    }

    /// The file reference (tag `51`), raw.
    ///
    /// Source: ISO/IEC 7816-4:2005 Table 91, §5.3.1.2.
    #[must_use]
    pub fn file_reference(&self) -> Option<&'a [u8]> {
        self.first(TAG_FILE_REFERENCE)
    }

    /// The uniform resource locator (tag `5F50`), raw.
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.2.1.4.
    #[must_use]
    pub fn url(&self) -> Option<&'a [u8]> {
        self.first(TAG_URL)
    }

    /// The command APDUs to perform (every tag `52`), in the order presented.
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.2.2.3 ("they shall be performed in the order presented in the template").
    pub fn command_apdus(&self) -> impl Iterator<Item = &'a [u8]> {
        tlv_objects(self.content)
            .map_while(Result::ok)
            .filter(|t| t.tag == TAG_COMMAND_APDU)
            .map(|t| t.value)
    }

    /// How the application is selected.
    ///
    /// # Errors
    ///
    /// [`SelectionError`] for a combination the text does not cover.
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.2.2.3.
    pub fn selection(&self) -> Result<AppSelection<'a>, SelectionError> {
        let commands = self.command_apdus().next().is_some();
        match self.file_reference() {
            Some(r) if r.len() >= 2 => {
                if commands {
                    Err(SelectionError::PathAndCommands)
                } else {
                    Ok(AppSelection::Path(r))
                }
            }
            Some(_) => Err(SelectionError::ShortFileReference),
            None if commands => Ok(AppSelection::Commands),
            None => Ok(AppSelection::DfName),
        }
    }

    /// The SELECT command for [`AppSelection::DfName`] with this template's AID.
    ///
    /// Source: ISO/IEC 7816-4:2005 §8.2.2.2.
    #[must_use]
    pub fn select_by_aid(&self, first: bool) -> Command<'a> {
        select_by_df_name(self.aid, first)
    }
}

/// One entry of EF.DIR.
///
/// Source: ISO/IEC 7816-4:2005 §8.2.1.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirEntry<'a> {
    /// An application template (tag `61`).
    Template(ApplicationTemplate<'a>),
    /// A bare application identifier data object (tag `4F`): selected by DF name (§8.2.2.3).
    Aid(&'a [u8]),
    /// Any other object, not interpreted.
    Other(Tlv<'a>),
}

/// The content of EF.DIR: application templates and application identifier objects, in any order.
///
/// Source: ISO/IEC 7816-4:2005 §8.2.1.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EfDir<'a> {
    content: &'a [u8],
}

impl<'a> EfDir<'a> {
    /// Wraps the bytes read from EF.DIR.
    #[must_use]
    pub const fn new(content: &'a [u8]) -> Self {
        Self { content }
    }

    /// The entries in order. A malformed object ends the iteration after one error; a template or a bare
    /// identifier that does not read is an error item and the next entry is still returned.
    pub fn entries(&self) -> impl Iterator<Item = Result<DirEntry<'a>, DirError>> {
        tlv_objects(self.content).map(|t| {
            let t = t?;
            match t.tag {
                TAG_APPLICATION_TEMPLATE => {
                    ApplicationTemplate::from_tlv(t).map(DirEntry::Template)
                }
                TAG_APPLICATION_IDENTIFIER => checked_aid(t.value).map(DirEntry::Aid),
                _ => Ok(DirEntry::Other(t)),
            }
        })
    }
}

/// The SELECT command that selects an application by its identifier as DF name: `00A4 0400` for the first
/// selection and `00A4 0402` for the next ones, the AID as the data field.
///
/// Source: ISO/IEC 7816-4:2005 §8.2.2.2.
#[must_use]
pub const fn select_by_df_name(aid: &[u8], first: bool) -> Command<'_> {
    Command::new(0x00, 0xA4, 0x04, if first { 0x00 } else { 0x02 }).with_data(aid)
}

/// Why a path gives no SELECT sequence.
///
/// Source: ISO/IEC 7816-4:2005 §8.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathError {
    /// No bytes at all.
    TooShort,
    /// An odd length is a qualified path ending in a P1 byte; not built here.
    Qualified,
}

/// What a path ends on.
///
/// Source: ISO/IEC 7816-4:2005 §8.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathTarget {
    /// A DF: every pair is selected with `00A4 0100 02`.
    Df,
    /// An EF: the last pair is selected with `00A4 0200 02`, the others with `00A4 0100 02`.
    Ef,
}

/// The SELECT commands of an even-length path, one per file identifier.
///
/// Source: ISO/IEC 7816-4:2005 §8.3.
#[derive(Clone, Debug)]
pub struct PathSelects<'a> {
    rest: &'a [u8],
    target: PathTarget,
}

/// The SELECT commands for a path of even length, two bytes or more.
///
/// Two bytes are a file identifier by §5.3.1.2, and §8.3 speaks of "three or more bytes", but §8.2.2.3 selects a
/// file reference "of two or more bytes" by path "according to 8.3". This crate follows §8.2.2.3, so what
/// [`ApplicationTemplate::selection`] calls a path is accepted: one SELECT, with the P1 of the last step of §8.3.
///
/// # Errors
///
/// [`PathError`].
///
/// Source: ISO/IEC 7816-4:2005 §8.2.2.3, §8.3, §5.3.1.2.
pub const fn select_path(path: &[u8], target: PathTarget) -> Result<PathSelects<'_>, PathError> {
    if path.len() % 2 == 1 {
        return Err(PathError::Qualified);
    }
    if path.is_empty() {
        return Err(PathError::TooShort);
    }
    Ok(PathSelects { rest: path, target })
}

impl<'a> Iterator for PathSelects<'a> {
    type Item = Command<'a>;

    fn next(&mut self) -> Option<Command<'a>> {
        let (id, rest) = self.rest.split_at_checked(2)?;
        self.rest = rest;
        let last = rest.is_empty();
        let p1 = if last && matches!(self.target, PathTarget::Ef) {
            0x02
        } else {
            0x01
        };
        Some(Command::new(0x00, 0xA4, p1, 0x00).with_data(id))
    }
}

/// The command that reads EF.DIR or EF.ATR once selected, by the access method of the card service data byte:
/// READ BINARY `00B0 0000`, READ RECORD(S) `00B2 0005` or GET DATA `00CA 0000`, each with an Le of zero bytes
/// (256 here, which a short form encodes as `00`). `None` for a reserved access value.
///
/// Source: ISO/IEC 7816-4:2005 §8.4, §8.1.1.2.3 (Table 85).
#[must_use]
pub fn read_dir_atr(access: DirAtrAccess) -> Option<Command<'static>> {
    let (ins, p1, p2) = match access {
        DirAtrAccess::ReadBinary => (0xB0, 0x00, 0x00),
        DirAtrAccess::ReadRecord => (0xB2, 0x00, 0x05),
        DirAtrAccess::GetData => (0xCA, 0x00, 0x00),
        DirAtrAccess::Reserved(_) => return None,
    };
    Some(Command::new(0x00, ins, p1, p2).with_le(256))
}
