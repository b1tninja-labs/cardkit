//! Response APDUs.

use crate::{Error, StatusWord};

/// A response APDU: the data field followed by `SW1 SW2`.
///
/// The data borrows from the input. A response of exactly two bytes has an empty data field.
///
/// Source: SP 800-73-5 Part 2 §3.1.1 and §3.1.2 (response syntax: data field, then `SW1-SW2`);
/// CCID 1.1 §7.3 (`abData = (Data(Licc), 90h, 00h)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response<'a> {
    /// The response data field, possibly empty.
    pub data: &'a [u8],
    /// The trailing status word.
    pub status: StatusWord,
}

impl<'a> Response<'a> {
    /// Splits `bytes` into data and the last two bytes as the status word.
    ///
    /// # Errors
    ///
    /// [`Error::ResponseTooShort`] if there are fewer than two bytes.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let (data, [sw1, sw2]) = bytes
            .split_last_chunk::<2>()
            .ok_or(Error::ResponseTooShort)?;
        Ok(Self {
            data,
            status: StatusWord::new(*sw1, *sw2),
        })
    }
}
