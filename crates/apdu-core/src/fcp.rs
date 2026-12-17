//! File control parameters: the file descriptor of tag `82` (Table 12, Table 14) with the data coding byte of
//! Table 87 that may follow it, and the life cycle status byte (Table 13).
//!
//! Source: ISO/IEC 7816-4:2005 §5.3.3 (Tables 11 and 12), §5.3.3.2 (Table 13), §5.3.3.3 (Table 14), read from the
//! PDF with `pdftotext -raw` and checked against `-layout`. In Tables 13 and 14 each row is eight bit cells and a
//! meaning; where a cell spans several bits ("Not all set to 1" over bits 6 to 4 of Table 14) the row's cell count
//! fixes the span. Both extractions share one text layer.

use core::fmt;

use crate::historical::DataCodingByte;
use crate::tlv::{TlvError, tlv_objects};

/// The tag of the file descriptor data element (and of the data coding byte and record sizes that follow it).
///
/// Source: ISO/IEC 7816-4:2005 §5.3.3 (Table 12).
pub const TAG_FILE_DESCRIPTOR: u32 = 0x82;

/// The tag of the life cycle status byte.
///
/// Source: ISO/IEC 7816-4:2005 §5.3.3 (Table 12), §5.3.3.2.
pub const TAG_LIFE_CYCLE_STATUS: u32 = 0x8A;

/// The tag of the FCP template.
///
/// Source: ISO/IEC 7816-4:2005 §5.3.3 (Table 11).
pub const TAG_FCP_TEMPLATE: u32 = 0x62;

/// The life cycle status byte, as the primary states of §5.3.3.2 give them.
///
/// Source: ISO/IEC 7816-4:2005 §5.3.3.2, Table 13: `00` no information, `01` creation, `03` initialisation,
/// `05` and `07` operational (activated), `04` and `06` operational (deactivated), `0C` to `0F` termination;
/// `10` to `FF` proprietary; every other value reserved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifeCycle {
    /// `00`.
    NoInformation,
    /// `01`.
    Creation,
    /// `03`.
    Initialisation,
    /// Bits 4 to 1 are `01x1` (bit 2 is "don't care").
    OperationalActivated,
    /// Bits 4 to 1 are `01x0`.
    OperationalDeactivated,
    /// Bits 4 to 1 are `11xx`.
    Termination,
    /// `10` to `FF`: bits 8 to 5 are not all zero.
    Proprietary(u8),
    /// `02`, `08` to `0B`: interindustry values the table does not list.
    Reserved(u8),
}

impl LifeCycle {
    /// Reads a life cycle status byte.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.3.3.2, Table 13.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        if byte & 0xF0 != 0 {
            return Self::Proprietary(byte);
        }
        match byte {
            0x00 => Self::NoInformation,
            0x01 => Self::Creation,
            0x03 => Self::Initialisation,
            0x05 | 0x07 => Self::OperationalActivated,
            0x04 | 0x06 => Self::OperationalDeactivated,
            0x0C..=0x0F => Self::Termination,
            _ => Self::Reserved(byte),
        }
    }
}

/// The category of an elementary file.
///
/// Source: ISO/IEC 7816-4:2005 §5.3.3.3, Table 14 (bits 6 to 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EfCategory {
    /// `000`.
    Working,
    /// `001`.
    Internal,
    /// Any other value that is not `111`.
    Proprietary,
}

/// The structure of an elementary file whose category the descriptor gives.
///
/// Source: ISO/IEC 7816-4:2005 §5.3.3.3, Table 14 (bits 3 to 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EfStructure {
    /// `000`: no information given.
    NoInformation,
    /// `001`.
    Transparent,
    /// `010`: linear, fixed size, no further information.
    LinearFixed,
    /// `011`: linear, fixed size, TLV structure.
    LinearFixedTlv,
    /// `100`: linear, variable size, no further information.
    LinearVariable,
    /// `101`: linear, variable size, TLV structure.
    LinearVariableTlv,
    /// `110`: cyclic, fixed size, no further information.
    CyclicFixed,
    /// `111`: cyclic, fixed size, TLV structure.
    CyclicFixedTlv,
}

/// What the file descriptor byte says the file is.
///
/// Source: ISO/IEC 7816-4:2005 §5.3.3.3, Table 14.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileType {
    /// Bits 6 to 1 are `111000`.
    Df,
    /// Bits 6 to 4 not all 1: an EF with a category and a structure.
    Ef {
        /// Bits 6 to 4.
        category: EfCategory,
        /// Bits 3 to 1.
        structure: EfStructure,
    },
    /// Bits 6 to 1 are `111001`: TLV structure for BER-TLV data objects.
    BerTlvEf,
    /// Bits 6 to 1 are `111010`: TLV structure for SIMPLE-TLV data objects.
    SimpleTlvEf,
}

/// The file descriptor byte, the first byte of the data element of tag `82`.
///
/// Source: ISO/IEC 7816-4:2005 §5.3.3.3, Table 14.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileDescriptorByte(pub u8);

impl FileDescriptorByte {
    /// Bit 7: the file is shareable, i.e. "supports at least concurrent access on different logical channels";
    /// bit 8 must be 0 for the byte to be defined.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.3.3.3, Table 14 (`00` not shareable, `01` shareable).
    #[must_use]
    pub const fn shareable(self) -> bool {
        self.0 & 0x40 != 0
    }

    /// The type of file; `None` when bit 8 is set or bits 6 to 1 are one of the unlisted `111xxx` values
    /// ("any other value is reserved for future use").
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.3.3.3, Table 14.
    #[must_use]
    pub const fn file_type(self) -> Option<FileType> {
        if self.0 & 0x80 != 0 {
            return None;
        }
        let low6 = self.0 & 0x3F;
        let category = low6 >> 3;
        let structure = low6 & 0x07;
        if category == 0b111 {
            return match structure {
                0b000 => Some(FileType::Df),
                0b001 => Some(FileType::BerTlvEf),
                0b010 => Some(FileType::SimpleTlvEf),
                _ => None,
            };
        }
        let category = match category {
            0b000 => EfCategory::Working,
            0b001 => EfCategory::Internal,
            _ => EfCategory::Proprietary,
        };
        let structure = match structure {
            0b000 => EfStructure::NoInformation,
            0b001 => EfStructure::Transparent,
            0b010 => EfStructure::LinearFixed,
            0b011 => EfStructure::LinearFixedTlv,
            0b100 => EfStructure::LinearVariable,
            0b101 => EfStructure::LinearVariableTlv,
            0b110 => EfStructure::CyclicFixed,
            _ => EfStructure::CyclicFixedTlv,
        };
        Some(FileType::Ef {
            category,
            structure,
        })
    }
}

/// Why a file descriptor data element did not parse.
///
/// Source: ISO/IEC 7816-4:2005 §5.3.3 (Table 12: the value of tag `82` has 1, 2, 3 or 4, or 5 or 6 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FcpError {
    /// The value of tag `82` or `8A` has a length Table 12 does not list.
    BadLength {
        /// The tag.
        tag: u32,
        /// The length found.
        len: usize,
    },
    /// The control parameters are not well-formed BER-TLV.
    Tlv(TlvError),
}

impl fmt::Display for FcpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::BadLength { tag, len } => {
                write!(f, "tag {tag:02X} with {len} value bytes is not in Table 12")
            }
            Self::Tlv(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for FcpError {}

impl From<TlvError> for FcpError {
    fn from(e: TlvError) -> Self {
        Self::Tlv(e)
    }
}

/// The data element of tag `82`: the file descriptor byte, then optionally the data coding byte, the maximum
/// record size and the number of records.
///
/// Source: ISO/IEC 7816-4:2005 §5.3.3 (Table 12: lengths 1; 2; 3 or 4; 5 or 6), §5.3.3.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileDescriptor {
    /// The file descriptor byte (Table 14).
    pub descriptor: FileDescriptorByte,
    /// The data coding byte (Table 87), when the element has two or more bytes. When the card gives data coding
    /// bytes in several places the valid one is the closest to the file within the path from the MF (§5.3.3.3);
    /// that comparison is the caller's.
    pub data_coding: Option<DataCodingByte>,
    /// The maximum record size, on one byte (length 3) or two (length 4, 5 or 6).
    pub max_record_size: Option<u16>,
    /// The number of records, on one byte (length 5) or two (length 6).
    pub record_count: Option<u16>,
}

impl FileDescriptor {
    /// Reads the value of a tag `82` data element.
    ///
    /// # Errors
    ///
    /// [`FcpError::BadLength`] for 0 bytes or more than 6.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.3.3, Table 12.
    pub fn parse(value: &[u8]) -> Result<Self, FcpError> {
        let descriptor_and = |data_coding, max_record_size, record_count| Self {
            descriptor: FileDescriptorByte(value[0]),
            data_coding,
            max_record_size,
            record_count,
        };
        let dc = |i: usize| Some(DataCodingByte(value[i]));
        let be16 = |i: usize| u16::from_be_bytes([value[i], value[i + 1]]);
        match value.len() {
            1 => Ok(descriptor_and(None, None, None)),
            2 => Ok(descriptor_and(dc(1), None, None)),
            3 => Ok(descriptor_and(dc(1), Some(u16::from(value[2])), None)),
            4 => Ok(descriptor_and(dc(1), Some(be16(2)), None)),
            5 => Ok(descriptor_and(
                dc(1),
                Some(be16(2)),
                Some(u16::from(value[4])),
            )),
            6 => Ok(descriptor_and(dc(1), Some(be16(2)), Some(be16(4)))),
            len => Err(FcpError::BadLength {
                tag: TAG_FILE_DESCRIPTOR,
                len,
            }),
        }
    }
}

/// The file control parameters of one file: the objects inside an FCP template, read by tag.
///
/// Source: ISO/IEC 7816-4:2005 §5.3.3 (Tables 11 and 12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileControlParameters<'a> {
    objects: &'a [u8],
}

impl<'a> FileControlParameters<'a> {
    /// Wraps the value field of an FCP template: the data objects themselves.
    #[must_use]
    pub const fn new(objects: &'a [u8]) -> Self {
        Self { objects }
    }

    /// Wraps the response to SELECT when it is an FCP template (tag `62`); `None` when it begins with another
    /// tag. The FCI template (`6F`) and the FMD template (`64`) are not unwrapped.
    ///
    /// # Errors
    ///
    /// [`TlvError`] when the first object does not parse.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.3.3 (Table 11: "If the FCP or FMD option is set, then the corresponding tag
    /// is mandatory for introducing the template").
    pub fn from_template(response: &'a [u8]) -> Result<Option<Self>, TlvError> {
        match tlv_objects(response).next().transpose()? {
            Some(t) if t.tag == TAG_FCP_TEMPLATE => Ok(Some(Self::new(t.value))),
            _ => Ok(None),
        }
    }

    /// The value of the first data object with `tag`.
    ///
    /// # Errors
    ///
    /// [`TlvError`] when an object before the match does not parse.
    pub fn object(&self, tag: u32) -> Result<Option<&'a [u8]>, TlvError> {
        for object in tlv_objects(self.objects) {
            let object = object?;
            if object.tag == tag {
                return Ok(Some(object.value));
            }
        }
        Ok(None)
    }

    /// The file descriptor (tag `82`), if present.
    ///
    /// # Errors
    ///
    /// [`FcpError`] for malformed BER-TLV or a length Table 12 does not list.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.3.3, §5.3.3.3.
    pub fn file_descriptor(&self) -> Result<Option<FileDescriptor>, FcpError> {
        self.object(TAG_FILE_DESCRIPTOR)?
            .map(FileDescriptor::parse)
            .transpose()
    }

    /// The life cycle status byte (tag `8A`), if present.
    ///
    /// # Errors
    ///
    /// [`FcpError`] for malformed BER-TLV or a length other than 1.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.3.3 (Table 12: tag `8A`, length 1), §5.3.3.2.
    pub fn life_cycle(&self) -> Result<Option<LifeCycle>, FcpError> {
        match self.object(TAG_LIFE_CYCLE_STATUS)? {
            None => Ok(None),
            Some(&[b]) => Ok(Some(LifeCycle::from_byte(b))),
            Some(v) => Err(FcpError::BadLength {
                tag: TAG_LIFE_CYCLE_STATUS,
                len: v.len(),
            }),
        }
    }
}
