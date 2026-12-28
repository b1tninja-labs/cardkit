//! A response longer than one response APDU: `61 xx` and the bytes that GET RESPONSE still has to fetch.

use apdu_core::{Command, Error, Response, StatusWord};
use piv_model::{DataObject, StatusWord as PivStatus};

use crate::applet::{PivApplet, refuse, word};
use crate::backend::KeyBackend;
use crate::store::ObjectStore;
use crate::wipe::wipe;

/// The most data bytes this applet puts in one response APDU, 256: what a short Le of `00` asks for.
///
/// ISO/IEC 7816-4:2005 §7.6.1 ("within the limit of 256 for a short Le field"); SP 800-73-5 Part 2 §4.2.6.
pub const MAX_RESPONSE_DATA_LEN: usize = 256;

/// The longest header this applet writes in front of a value: `53 82 HH LL`.
///
/// ITU-T X.690 (02/2021) §8.1.3.5.
pub(crate) const MAX_HEADER_LEN: usize = 4;

/// Where the bytes after the header are.
#[derive(Clone, Copy)]
enum Source<'a> {
    /// A value borrowed from the caller.
    Object(&'a [u8]),
    /// This many bytes of the applet's computed-response buffer.
    Computed(usize),
    /// The value of this object in the store, of this length. No command can change it while this is pending:
    /// every command but GET RESPONSE discards it.
    Stored(DataObject, usize),
}

/// The response data not yet delivered: a short header held here, then a value borrowed from the caller or
/// held in the applet's computed buffer, so nothing is allocated.
///
/// SP 800-73-5 Part 2 §3.1.2 and footnote 5 (GET RESPONSE reads larger data objects).
#[derive(Clone, Copy)]
pub(crate) struct Pending<'a> {
    header: [u8; MAX_HEADER_LEN],
    header_len: usize,
    source: Source<'a>,
    sent: usize,
}

impl<'a> Pending<'a> {
    /// The whole of `header` then `value`, none of it sent. `header` is at most [`MAX_HEADER_LEN`] bytes.
    pub(crate) fn new(header_bytes: &[u8], value: &'a [u8]) -> Self {
        let mut header = [0; MAX_HEADER_LEN];
        header[..header_bytes.len()].copy_from_slice(header_bytes);
        Self {
            header,
            header_len: header_bytes.len(),
            source: Source::Object(value),
            sent: 0,
        }
    }

    /// The first `len` bytes of the computed buffer, none of them sent.
    pub(crate) const fn computed(len: usize) -> Self {
        Self {
            header: [0; MAX_HEADER_LEN],
            header_len: 0,
            source: Source::Computed(len),
            sent: 0,
        }
    }

    /// `header` then the store's value of `object`, `len` bytes long, none of it sent.
    pub(crate) fn stored(header_bytes: &[u8], object: DataObject, len: usize) -> Self {
        let mut pending = Self::new(header_bytes, &[]);
        pending.source = Source::Stored(object, len);
        pending
    }

    /// The object whose stored value this is.
    pub(crate) const fn object(&self) -> Option<DataObject> {
        match self.source {
            Source::Stored(object, _) => Some(object),
            _ => None,
        }
    }

    /// Whether the bytes are in the computed buffer.
    pub(crate) const fn is_computed(&self) -> bool {
        matches!(self.source, Source::Computed(_))
    }

    /// The number of bytes still to send.
    pub(crate) const fn remaining(&self) -> usize {
        let value_len = match self.source {
            Source::Object(value) => value.len(),
            Source::Computed(len) | Source::Stored(_, len) => len,
        };
        self.header_len + value_len - self.sent
    }

    /// Writes the next `ne` bytes, or all that are left, with `9000` or `61 xx`, and counts them as sent.
    /// `held` is the computed buffer or the stored value, whichever the source is.
    ///
    /// `xx` is the number of bytes left, and `00` when 256 or more are left (ISO/IEC 7816-4:2005 §5.1.3: SW2
    /// is used as the short Le of the next GET RESPONSE; SP 800-73-5 Part 2 Appendix A.6, Table 25, shows
    /// `61 00`).
    pub(crate) fn send(&mut self, ne: usize, held: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let n = ne.min(MAX_RESPONSE_DATA_LEN).min(self.remaining());
        let mut chunk = [0; MAX_RESPONSE_DATA_LEN];
        let header = &self.header[..self.header_len];
        let value = match self.source {
            Source::Object(value) => value,
            Source::Computed(len) | Source::Stored(_, len) => held.get(..len).unwrap_or(&[]),
        };
        let bytes = header.iter().chain(value).skip(self.sent);
        for (to, from) in chunk[..n].iter_mut().zip(bytes) {
            *to = *from;
        }
        let left = self.remaining() - n;
        let status = if left == 0 {
            StatusWord::SUCCESS
        } else {
            StatusWord(PivStatus::more_data(u8::try_from(left).unwrap_or(0)).0)
        };
        let written = Response::encode_into(&chunk[..n], status, out);
        // The part may be of a signature, a plaintext or a shared secret.
        wipe(&mut chunk);
        let len = written?;
        self.sent += n;
        Ok(len)
    }
}

impl<B: KeyBackend, S: ObjectStore> PivApplet<'_, B, S> {
    /// GET RESPONSE, ISO/IEC 7816-4:2005 §7.6.1, Table 81; SP 800-73-5 Part 2 Appendix A.4.1, Command 3.
    pub(crate) fn get_response(
        &mut self,
        cmd: &Command<'_>,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if cmd.p1 != 0 || cmd.p2 != 0 {
            return refuse(StatusWord(PivStatus::INCORRECT_P1_P2.0), out);
        }
        // Table 81: no data field, and Le present. yubikey-manager, on a card it takes to be on USB, sends the
        // four bytes without Le: with its setting that asks for all there is.
        let le = cmd.le.or(self.yubikey.map(|_| 256));
        let Some(le) = le.filter(|_| cmd.data.is_empty()) else {
            return refuse(word::WRONG_LENGTH, out);
        };
        // ISO/IEC 7816-4:2005 §5.1.3: GET RESPONSE is issued "with the same CLA". One on another channel
        // finds nothing, and what is pending stays.
        let channel = self.state.channel;
        let Some((_, mut pending)) = self.state.pending.filter(|(of, _)| *of == channel) else {
            return refuse(word::CONDITIONS_NOT_SATISFIED, out);
        };
        let held = match pending.object() {
            Some(object) => self.store.get(object).unwrap_or(&[]),
            None => &self.computed,
        };
        let len = pending.send(le as usize, held, out)?;
        self.state.pending = (pending.remaining() > 0).then_some((channel, pending));
        Ok(len)
    }
}
