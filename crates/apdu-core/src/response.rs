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

    /// Writes a response APDU, `data` followed by `status` as `SW1 SW2`, into `out` and returns its length.
    ///
    /// This is the card direction: [`Response::parse`] reads what a card sent, this writes it. Nothing is
    /// written when `out` is too small.
    ///
    /// Source: SP 800-73-5 Part 2 §3.1.1 and §3.1.2 (response syntax: data field, then `SW1-SW2`);
    /// CCID 1.1 §7.3 (`abData = (Data(Licc), 90h, 00h)`).
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `out` cannot hold `data.len() + 2` bytes.
    pub fn encode_into(data: &[u8], status: StatusWord, out: &mut [u8]) -> Result<usize, Error> {
        let needed = data.len() + 2;
        if out.len() < needed {
            return Err(Error::BufferTooSmall {
                needed,
                available: out.len(),
            });
        }
        out[..data.len()].copy_from_slice(data);
        out[data.len()..needed].copy_from_slice(&status.to_bytes());
        Ok(needed)
    }
}
