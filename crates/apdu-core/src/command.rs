//! Command APDUs: the four short cases and the extended forms.

use crate::Error;

/// Length of the header `CLA INS P1 P2`.
///
/// Source: SP 800-73-5 Part 2 §3.1 (every command syntax starts with these four bytes);
/// CCID 1.1 §7.3 (case 1 has `dwLength = 4`).
pub const HEADER_LEN: usize = 4;

/// Largest command data length in the short form: Lc is one byte.
///
/// Source: SP 800-73-5 Part 2 §4.2.4 (the first chained APDU carries "the first 255 bytes");
/// ISO/IEC 7816-4:2005 §5.1 (short Lc: one byte, `01` to `FF`, encodes Nc 1 to 255); ISO/IEC 7816-3:2006 §12.1.3 (cases 3S, 4S).
pub const SHORT_MAX_LC: usize = 255;

/// Largest expected response length in the short form: Le is one byte and `00` means 256.
///
/// Source: SP 800-73-5 Part 2 Table 24 (comment: Le `'00'` is a length of 256 bytes);
/// ISO/IEC 7816-4:2005 §5.1 (short Le: `00` means Ne is 256); ISO/IEC 7816-3:2006 §12.1.3 (cases 2S, 4S).
pub const SHORT_MAX_LE: u32 = 256;

/// Largest command data length in the extended form: Lc is `00` followed by two bytes.
///
/// Source: ISO/IEC 7816-4:2005 §5.1 (extended Lc: `00` then two bytes not `0000`, Nc 1 to 65 535);
/// ISO/IEC 7816-3:2006 §12.1.3 (cases 3E, 4E). Cross-check: CCID 1.1 §5.1
/// (`dwMaxCCIDMessageLength`, extended APDU level) bounds a message at 65544 bytes, which is
/// 4 + 3 + 65535 + 2.
pub const EXTENDED_MAX_LC: usize = 65_535;

/// Largest expected response length in the extended form: Le is two bytes and `0000` means 65536.
///
/// Source: ISO/IEC 7816-4:2005 §5.1 (extended Le: `0000` means Ne is 65 536); ISO/IEC 7816-3:2006 §12.1.3 (cases 2E, 4E).
pub const EXTENDED_MAX_LE: u32 = 65_536;

/// Which length encoding a command APDU uses.
///
/// Source: CCID 1.1 §3.2.2 ("short APDU" and "extended APDU", defined in ISO/IEC 7816-4 §5.3.2);
/// layout of the extended form: ISO/IEC 7816-4:2005 §5.1 and ISO/IEC 7816-3:2006 §12.1.3. Both say that short and extended
/// length fields are never mixed in one command, and that extended fields are for cards that state
/// the capability (default: short only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// One-byte Lc (1..=255) and one-byte Le (`00` is 256).
    Short,
    /// `00` + two-byte Lc (1..=65535) and two-byte Le (`0000` is 65536); with no data the Le is
    /// `00` + two bytes.
    Extended,
}

impl Form {
    /// Largest data length the form carries.
    #[must_use]
    pub const fn max_lc(self) -> usize {
        match self {
            Self::Short => SHORT_MAX_LC,
            Self::Extended => EXTENDED_MAX_LC,
        }
    }

    /// Largest Le the form carries.
    #[must_use]
    pub const fn max_le(self) -> u32 {
        match self {
            Self::Short => SHORT_MAX_LE,
            Self::Extended => EXTENDED_MAX_LE,
        }
    }
}

/// A command APDU: `CLA INS P1 P2`, optional data (Lc), optional expected length (Le).
///
/// `data` is empty when there is no Lc field; a command with an Lc of 0 does not exist. `le` is
/// the number of response bytes expected, `Some(1..=65536)`; the wire value `00` is *not*
/// stored, `Some(256)` is.
///
/// The four short cases (SP 800-73-5 Part 2 §3 command syntaxes; CCID 1.1 §7.3 sequence cases):
/// no data and no Le (case 1), Le only (case 2), data only (case 3), data and Le (case 4).
///
/// Source: ISO/IEC 7816-4:2005 §5.1 and ISO/IEC 7816-3:2006 §12.1.2 (the four cases), with the short-form byte layout shown by
/// CCID 1.1 §7.3 and the worked commands of SP 800-73-5 Part 2 Appendix A.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Command<'a> {
    /// Class byte. SP 800-73-5 Part 2 Table 2 and §3.2.1: `00`, `10` chaining, `0C` and `1C` for
    /// secure messaging.
    pub cla: u8,
    /// Instruction byte.
    pub ins: u8,
    /// Parameter 1.
    pub p1: u8,
    /// Parameter 2.
    pub p2: u8,
    /// Command data field, borrowed; empty means "no Lc".
    pub data: &'a [u8],
    /// Expected response length in bytes (1..=65536); `None` means "no Le".
    pub le: Option<u32>,
}

impl<'a> Command<'a> {
    /// A case 1 command: header only.
    ///
    /// Source: SP 800-73-5 Part 2 §3.2.1 (VERIFY with Lc absent); CCID 1.1 §7.3.
    #[must_use]
    pub const fn new(cla: u8, ins: u8, p1: u8, p2: u8) -> Self {
        Self {
            cla,
            ins,
            p1,
            p2,
            data: &[],
            le: None,
        }
    }

    /// The same command with a data field.
    #[must_use]
    pub const fn with_data(mut self, data: &'a [u8]) -> Self {
        self.data = data;
        self
    }

    /// The same command expecting `le` response bytes (1..=65536; validated on encode).
    #[must_use]
    pub const fn with_le(mut self, le: u32) -> Self {
        self.le = Some(le);
        self
    }

    fn check(&self, form: Form) -> Result<(), Error> {
        if self.data.len() > form.max_lc() {
            return Err(Error::DataTooLong {
                len: self.data.len(),
                max: form.max_lc(),
            });
        }
        match self.le {
            Some(le) if le == 0 || le > form.max_le() => Err(Error::LeOutOfRange {
                le,
                max: form.max_le(),
            }),
            _ => Ok(()),
        }
    }

    /// The shortest form that carries this command: [`Form::Short`] if the data and Le fit,
    /// else [`Form::Extended`].
    ///
    /// # Errors
    ///
    /// [`Error::DataTooLong`] or [`Error::LeOutOfRange`] if not even the extended form fits.
    pub fn natural_form(&self) -> Result<Form, Error> {
        if self.check(Form::Short).is_ok() {
            Ok(Form::Short)
        } else {
            self.check(Form::Extended)?;
            Ok(Form::Extended)
        }
    }

    /// The number of bytes [`encode_into`](Self::encode_into) writes for `form`.
    ///
    /// # Errors
    ///
    /// [`Error::DataTooLong`] or [`Error::LeOutOfRange`] if the command does not fit `form`.
    pub fn encoded_len(&self, form: Form) -> Result<usize, Error> {
        self.check(form)?;
        let data = self.data.len();
        let (lc_size, expect_size) = match form {
            Form::Short => (usize::from(data > 0), 1),
            // With data the Le is two bytes after the 3-byte Lc; without data it is 3 bytes.
            Form::Extended if data > 0 => (3, 2),
            Form::Extended => (0, 3),
        };
        let expect_size = if self.le.is_some() { expect_size } else { 0 };
        Ok(HEADER_LEN + lc_size + data + expect_size)
    }

    /// Encodes the APDU into `out` in `form` and returns the number of bytes written.
    ///
    /// Nothing is written unless the whole APDU fits.
    ///
    /// # Errors
    ///
    /// [`Error::DataTooLong`], [`Error::LeOutOfRange`] or [`Error::BufferTooSmall`].
    pub fn encode_into(&self, form: Form, out: &mut [u8]) -> Result<usize, Error> {
        let needed = self.encoded_len(form)?;
        if out.len() < needed {
            return Err(Error::BufferTooSmall {
                needed,
                available: out.len(),
            });
        }
        out[..HEADER_LEN].copy_from_slice(&[self.cla, self.ins, self.p1, self.p2]);
        let mut pos = HEADER_LEN;
        let len = self.data.len();
        let too_long = Error::DataTooLong {
            len,
            max: form.max_lc(),
        };
        match form {
            Form::Short => {
                if len > 0 {
                    out[pos] = u8::try_from(len).map_err(|_| too_long)?;
                    pos += 1;
                    out[pos..pos + len].copy_from_slice(self.data);
                    pos += len;
                }
                if let Some(le) = self.le {
                    // 256 is the wire value 00: the low byte of the big-endian form.
                    out[pos] = le.to_be_bytes()[3];
                    pos += 1;
                }
            }
            Form::Extended => {
                if len > 0 {
                    let lc = u16::try_from(len).map_err(|_| too_long)?;
                    out[pos] = 0;
                    out[pos + 1..pos + 3].copy_from_slice(&lc.to_be_bytes());
                    pos += 3;
                    out[pos..pos + len].copy_from_slice(self.data);
                    pos += len;
                    if let Some(le) = self.le {
                        out[pos..pos + 2].copy_from_slice(&le.to_be_bytes()[2..]);
                        pos += 2;
                    }
                } else if let Some(le) = self.le {
                    out[pos] = 0;
                    out[pos + 1..pos + 3].copy_from_slice(&le.to_be_bytes()[2..]);
                    pos += 3;
                }
            }
        }
        debug_assert_eq!(pos, needed);
        Ok(pos)
    }

    /// Parses a command APDU and reports the form it was written in.
    ///
    /// The bytes after the header are decoded with the ISO length-decoding rule, B being the
    /// body length and `b1` its first byte:
    ///
    /// * B = 0: case 1.
    /// * B = 1: case 2 short, Le = `b1`, with `00` meaning 256.
    /// * `b1` != 0 and B > 1: short Lc = `b1`; B = 1 + Lc is case 3, B = 2 + Lc is case 4.
    /// * `b1` = 0 and B = 3: case 2 extended, Le = next two bytes, with `0000` meaning 65536.
    /// * `b1` = 0 and B > 3: extended Lc = next two bytes (must not be 0); B = 3 + Lc is case 3,
    ///   B = 5 + Lc is case 4.
    ///
    /// Anything else, including a short Lc of 0 (B = 2, `b1` = 0), is [`Error::BadCommandLength`].
    /// An extended command that would also fit the short form parses as extended.
    ///
    /// Source: ISO/IEC 7816-3:2006 §12.1.3 (Table 13, the seven cases 1, 2S, 3S, 4S, 2E, 3E, 4E; any other
    /// byte string is invalid), read through the `primarysource` ISO collection; ISO/IEC 7816-4:2005 §5.1 for the
    /// field definitions. Checked against the worked commands of SP 800-73-5 Part 2 Appendix A,
    /// all of which are short. A header-only command is case 1, which the standard does not
    /// tie to either length form; [`Form::Short`] is this crate's label for it.
    ///
    /// # Errors
    ///
    /// [`Error::CommandTooShort`] for fewer than 4 bytes, [`Error::BadCommandLength`] when the
    /// body matches no case.
    pub fn parse(bytes: &'a [u8]) -> Result<(Self, Form), Error> {
        let [cla, ins, p1, p2, body @ ..] = bytes else {
            return Err(Error::CommandTooShort);
        };
        let base = Self::new(*cla, *ins, *p1, *p2);
        match body {
            [] => Ok((base, Form::Short)),
            [le] => Ok((base.with_le(short_le(*le)), Form::Short)),
            [0, _] => Err(Error::BadCommandLength),
            [0, hi, lo] => Ok((
                base.with_le(extended_le(u16::from_be_bytes([*hi, *lo]))),
                Form::Extended,
            )),
            [0, hi, lo, rest @ ..] => {
                let lc = usize::from(u16::from_be_bytes([*hi, *lo]));
                if lc == 0 {
                    return Err(Error::BadCommandLength);
                }
                match rest.len().checked_sub(lc) {
                    Some(0) => Ok((base.with_data(rest), Form::Extended)),
                    Some(2) => {
                        let (data, le) = rest.split_at(lc);
                        Ok((
                            base.with_data(data)
                                .with_le(extended_le(u16::from_be_bytes([le[0], le[1]]))),
                            Form::Extended,
                        ))
                    }
                    _ => Err(Error::BadCommandLength),
                }
            }
            [lc, rest @ ..] => {
                let lc = usize::from(*lc);
                match rest.len().checked_sub(lc) {
                    Some(0) => Ok((base.with_data(rest), Form::Short)),
                    Some(1) => {
                        let (data, le) = rest.split_at(lc);
                        Ok((base.with_data(data).with_le(short_le(le[0])), Form::Short))
                    }
                    _ => Err(Error::BadCommandLength),
                }
            }
        }
    }
}

/// Short Le byte to byte count: `00` is 256.
fn short_le(byte: u8) -> u32 {
    if byte == 0 { 256 } else { u32::from(byte) }
}

/// Extended Le to byte count: `0000` is 65536.
fn extended_le(value: u16) -> u32 {
    if value == 0 { 65_536 } else { u32::from(value) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_le_and_extended_le_decode_zero_as_the_maximum() {
        assert_eq!(short_le(0), 256);
        assert_eq!(short_le(1), 1);
        assert_eq!(short_le(255), 255);
        assert_eq!(extended_le(0), 65_536);
        assert_eq!(extended_le(1), 1);
        assert_eq!(extended_le(65_535), 65_535);
    }

    #[test]
    fn form_limits_are_the_documented_constants() {
        assert_eq!(Form::Short.max_lc(), 255);
        assert_eq!(Form::Short.max_le(), 256);
        assert_eq!(Form::Extended.max_lc(), 65_535);
        assert_eq!(Form::Extended.max_le(), 65_536);
    }

    #[test]
    fn encoded_len_equals_bytes_written() {
        let data = [1u8; 40];
        for form in [Form::Short, Form::Extended] {
            for with_data in [false, true] {
                for le in [None, Some(7)] {
                    let mut c = Command::new(0, 1, 2, 3);
                    if with_data {
                        c = c.with_data(&data);
                    }
                    c.le = le;
                    let mut buf = [0u8; 64];
                    assert_eq!(c.encoded_len(form), c.encode_into(form, &mut buf));
                }
            }
        }
    }
}
