//! Command chaining: the CLA chaining bit and a fragmenter.
//!
//! Command chaining is a property of the class byte of consecutive command APDUs. It is not the
//! T=1 I-block chaining of the transport layer (CCID 1.1 §7.4); the two are independent.

use crate::{Command, Error};

/// Bit 5 of CLA (`0x10`): set on every command of a chain except the last.
///
/// Source: SP 800-73-5 Part 2 Table 24 comment ("Bit 5 of the CLA byte is set to one to indicate
/// that command chaining is needed"), Appendix A.4.1 (CLA `'10'` "indicating command chaining",
/// `'00'` "indicates last command of the chain"), §3.2.1 (CLA `00` or `10`, `0C` or `1C`). The
/// definition of the class byte is ISO/IEC 7816-4:2005 §5.1.1 (Tables 2 and 3) and §5.1.1.1
/// (command chaining); ISO/IEC 7816-3:2006 §12.2.1 repeats it for T=0.
///
/// The helpers below are plain bit operations. In ISO/IEC 7816-4:2005 bit 5 is the chaining flag
/// in both interindustry ranges: `000x xxxx` (`00` to `1F`, Table 2) and `01xx xxxx` (`40` to
/// `7F`, Table 3, where bit 6 is secure messaging and bits 4 to 1 the channel). `20` to `3F` is
/// reserved, bit 5 of the proprietary class `80` to `FE` is defined by the application context
/// and `FF` is invalid. The helpers do not check the class range, so on `20` to `3F` and `80`
/// to `FE` they edit a bit that is not a chaining flag. [`try_set_chaining`](crate::try_set_chaining)
/// and [`try_clear_chaining`](crate::try_clear_chaining) refuse those ranges. A later edition of
/// 7816-4 may differ.
pub const CHAINING_BIT: u8 = 0x10;

/// `cla` with the chaining bit set.
///
/// Source: see [`CHAINING_BIT`]; `00` becomes `10` and `0C` becomes `1C` (SP 800-73-5 Part 2
/// §3.2.1, §4.2.4).
#[must_use]
pub const fn set_chaining(cla: u8) -> u8 {
    cla | CHAINING_BIT
}

/// `cla` with the chaining bit cleared.
///
/// Source: see [`CHAINING_BIT`].
#[must_use]
pub const fn clear_chaining(cla: u8) -> u8 {
    cla & !CHAINING_BIT
}

/// True if `cla` has the chaining bit set, meaning more commands of the chain follow.
///
/// Source: see [`CHAINING_BIT`].
#[must_use]
pub const fn is_chaining(cla: u8) -> bool {
    cla & CHAINING_BIT != 0
}

/// Default chunk length: 255, the largest short Lc.
///
/// Source: SP 800-73-5 Part 2 §4.2.4 ("the first APDU contains the first 255 bytes"), Table 24
/// (`Lc = 'FF'` on the first command of a chain).
pub const DEFAULT_CHUNK_LEN: usize = 255;

/// Largest chunk length a [`Fragmenter`] accepts. Chunks are short-form commands.
pub const MAX_CHUNK_LEN: usize = 255;

/// Splits one command into the commands of a chain.
///
/// It is an iterator over [`Command`]s that borrow from the original data. Every chunk but the
/// last carries exactly `chunk_len` bytes, has the chaining bit set in CLA and no Le; the last
/// carries the rest (1..=`chunk_len` bytes), has the chaining bit cleared and carries the
/// original Le. Data of 0 bytes yields one unchanged command (CLA with the bit cleared) and data
/// of `chunk_len` bytes or fewer yields one command, so a command that fits is never chained.
///
/// Source: SP 800-73-5 Part 2 Table 24 and Appendix A.4.1 (the first command of the chain has
/// CLA `10`, Lc `FF` and "Le: Absent"; the last has CLA `00`, the remaining data and Le `00`),
/// §4.2.4 (secure messaging: `1C` first, `0C` last, Le `00` on the second); ISO/IEC 7816-4:2005
/// §5.1.1.1 defines chaining (the other seven CLA bits stay constant along the chain).
///
/// The fragmenter does not transmit and does not look at the status word of each response; a
/// card answers `9000` without data to each non-final command (Appendix A.4.1, Response 1), and
/// checking that is the exchange layer's job.
#[derive(Clone, Debug)]
pub struct Fragmenter<'a> {
    template: Command<'a>,
    chunk_len: usize,
    offset: usize,
    finished: bool,
}

impl<'a> Fragmenter<'a> {
    /// A fragmenter with chunks of [`DEFAULT_CHUNK_LEN`] bytes.
    #[must_use]
    pub fn new(command: Command<'a>) -> Self {
        Self {
            template: command,
            chunk_len: DEFAULT_CHUNK_LEN,
            offset: 0,
            finished: false,
        }
    }

    /// A fragmenter with chunks of `chunk_len` bytes, 1..=[`MAX_CHUNK_LEN`].
    ///
    /// # Errors
    ///
    /// [`Error::InvalidChunkLen`] for 0 or more than 255.
    pub fn with_chunk_len(command: Command<'a>, chunk_len: usize) -> Result<Self, Error> {
        if chunk_len == 0 || chunk_len > MAX_CHUNK_LEN {
            return Err(Error::InvalidChunkLen { len: chunk_len });
        }
        Ok(Self {
            chunk_len,
            ..Self::new(command)
        })
    }

    /// How many commands are left to yield.
    fn remaining(&self) -> usize {
        if self.finished {
            0
        } else {
            let left = self.template.data.len() - self.offset;
            left.div_ceil(self.chunk_len).max(1)
        }
    }
}

impl<'a> Iterator for Fragmenter<'a> {
    type Item = Command<'a>;

    fn next(&mut self) -> Option<Command<'a>> {
        if self.finished {
            return None;
        }
        let data = self.template.data;
        let left = data.len() - self.offset;
        let mut next = self.template;
        if left <= self.chunk_len {
            next.data = &data[self.offset..];
            next.cla = clear_chaining(self.template.cla);
            self.finished = true;
        } else {
            next.data = &data[self.offset..self.offset + self.chunk_len];
            next.cla = set_chaining(self.template.cla);
            next.le = None;
            self.offset += self.chunk_len;
        }
        Some(next)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.remaining();
        (n, Some(n))
    }
}

impl ExactSizeIterator for Fragmenter<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_and_clear_are_inverse_on_a_cla_without_the_bit() {
        for cla in [0x00u8, 0x0C, 0x80, 0x8C] {
            assert_eq!(clear_chaining(set_chaining(cla)), cla);
            assert!(is_chaining(set_chaining(cla)));
        }
    }

    #[test]
    fn remaining_counts_chunks() {
        let data = [0u8; 700];
        let cmd = Command::new(0, 0, 0, 0).with_data(&data);
        assert_eq!(Fragmenter::new(cmd).remaining(), 3);
        let cmd = Command::new(0, 0, 0, 0);
        assert_eq!(Fragmenter::new(cmd).remaining(), 1);
    }
}
