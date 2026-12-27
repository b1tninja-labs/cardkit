//! The exchange procedure: chain, send, resend after `6Cxx`, follow `61xx`.

use apdu_core::{
    Class, Command, EXTENDED_MAX_LC, Form, HEADER_LEN, MAX_CHUNK_LEN, Response, StatusClass,
    StatusWord, clear_chaining, get_response_for, set_chaining,
};

use crate::{Capabilities, Chaining, Error, GetResponseCla, Oversize, Policy, Transmit, WrongLe};

/// The two scratch buffers [`exchange`] needs; the caller supplies both.
///
/// `command` holds one encoded command APDU, so it should be at least
/// [`Capabilities::max_command`] bytes (261 for short APDUs). `response` receives one response
/// APDU, so it should be at least [`Capabilities::max_response`] bytes (258 for short APDUs); a
/// shorter one is passed to the transport as it is and the transport reports its own error.
///
/// Source: CCID 1.1 §5.1 (the message size bounds); the buffers are this crate's design
/// (no allocation, layers.md §2).
#[derive(Debug)]
pub struct Buffers<'a> {
    /// Receives each encoded command APDU before it is handed to the transport.
    pub command: &'a mut [u8],
    /// Receives each response APDU from the transport.
    pub response: &'a mut [u8],
}

/// Why the single-APDU form selection failed; converted to [`Error`] by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FormError {
    Encode(apdu_core::Error),
    TooLarge { needed: usize, max: usize },
}

impl<E> From<FormError> for Error<E> {
    fn from(e: FormError) -> Self {
        match e {
            FormError::Encode(e) => Self::Apdu(e),
            FormError::TooLarge { needed, max } => Self::CommandTooLarge { needed, max },
        }
    }
}

/// The form in which `command` goes out as ONE APDU on a transport with `caps`: short if it
/// fits (data up to 255, Le up to 256, total within `max_command`), else extended if the
/// transport carries it and it fits, else the error of the last form tried.
///
/// Source: ISO/IEC 7816-4:2005 §5.1 and ISO/IEC 7816-3:2006 §12.1.3 for the two length encodings, implemented by
/// `apdu-core`; CCID 1.1 §5.1 for the transport's limit.
fn single_form(command: &Command<'_>, caps: &Capabilities) -> Result<Form, FormError> {
    let mut error = FormError::TooLarge {
        needed: 0,
        max: caps.max_command,
    };
    let forms: &[Form] = if caps.extended {
        &[Form::Short, Form::Extended]
    } else {
        &[Form::Short]
    };
    for &form in forms {
        match command.encoded_len(form) {
            Ok(needed) if needed <= caps.max_command => return Ok(form),
            Ok(needed) => {
                error = FormError::TooLarge {
                    needed,
                    max: caps.max_command,
                };
            }
            Err(e) => error = FormError::Encode(e),
        }
    }
    Err(error)
}

/// The output accumulator: response data of every response, in order.
struct Sink<'o> {
    buf: &'o mut [u8],
    len: usize,
}

impl<'o> Sink<'o> {
    fn push<E>(&mut self, data: &[u8]) -> Result<(), Error<E>> {
        let end = self
            .len
            .checked_add(data.len())
            .filter(|&end| end <= self.buf.len())
            .ok_or(Error::OutputFull {
                capacity: self.buf.len(),
            })?;
        self.buf[self.len..end].copy_from_slice(data);
        self.len = end;
        Ok(())
    }

    fn into_response(self, status: StatusWord) -> Response<'o> {
        let buf: &'o [u8] = self.buf;
        Response {
            data: &buf[..self.len],
            status,
        }
    }
}

/// The transport with its buffers: sends one command, reports status and data length.
struct Link<'t, 'b, T: Transmit> {
    transport: &'t mut T,
    caps: Capabilities,
    tx: &'b mut [u8],
    rx: &'b mut [u8],
    /// The status the card gave the command itself, set once its last piece has been answered.
    answered: &'b mut Option<StatusWord>,
}

impl<T: Transmit> Link<'_, '_, T> {
    /// Sends `command` in `form` and parses the response. The response data is
    /// `self.rx[..data_len]`.
    fn send(
        &mut self,
        command: &Command<'_>,
        form: Form,
    ) -> Result<(StatusWord, usize), Error<T::Error>> {
        let needed = command.encoded_len(form)?;
        if needed > self.caps.max_command {
            return Err(Error::CommandTooLarge {
                needed,
                max: self.caps.max_command,
            });
        }
        let sent = command.encode_into(form, self.tx)?;
        let capacity = self.rx.len().min(self.caps.max_response);
        let reported = self
            .transport
            .transmit(&self.tx[..sent], &mut self.rx[..capacity])
            .map_err(Error::Transport)?;
        if reported > capacity {
            return Err(Error::TransportLength { reported, capacity });
        }
        let response = Response::parse(&self.rx[..reported])?;
        Ok((response.status, response.data.len()))
    }

    /// Whether a `6Cxx` to `command` is answered by sending it again: the reader did not resolve it, the policy
    /// allows a resend, and the command had an Le to correct.
    fn may_resend(&self, command: &Command<'_>, policy: &Policy) -> bool {
        !self.caps.reader_resolves && policy.wrong_le == WrongLe::Resend && command.le.is_some()
    }

    /// Sends the command that ends the exchange (the only command, or the last of a chain):
    /// resends once after `6Cxx`, appends the data, then follows `61xx` with GET RESPONSE.
    /// Returns the final status.
    fn complete(
        &mut self,
        command: &Command<'_>,
        policy: &Policy,
        sink: &mut Sink<'_>,
    ) -> Result<StatusWord, Error<T::Error>> {
        let form = single_form(command, &self.caps)?;
        let (mut status, mut data_len) = self.send(command, form)?;
        let cla = command.cla;

        if let (true, StatusClass::WrongLength { exact_le }) =
            (self.may_resend(command, policy), status.class())
        {
            let mut again = *command;
            again.le = Some(le_from_sw2(exact_le));
            let form = single_form(&again, &self.caps)?;
            (status, data_len) = self.send(&again, form)?;
            if let StatusClass::WrongLength { exact_le } = status.class() {
                return Err(Error::RepeatedWrongLe { sw2: exact_le });
            }
        }
        self.finish(cla, status, data_len, policy, sink)
    }

    /// What follows the response to the command itself: records its status, appends its data and follows
    /// `61xx` with GET RESPONSE. Returns the final status.
    fn finish(
        &mut self,
        cla: u8,
        mut status: StatusWord,
        data_len: usize,
        policy: &Policy,
        sink: &mut Sink<'_>,
    ) -> Result<StatusWord, Error<T::Error>> {
        // The command's own status, before GET RESPONSE can replace it or fail.
        *self.answered = Some(status);
        sink.push(&self.rx[..data_len])?;

        // 61xx: unless the reader already did this, fetch the rest. A status that is not 61xx
        // ends the loop at once, which is why a reader that resolved it makes this a no-op.
        // The data bytes one response can carry besides SW1 SW2.
        let room = u32::try_from(self.caps.max_response.saturating_sub(2)).unwrap_or(u32::MAX);
        let mut rounds = 0usize;
        while !self.caps.reader_resolves {
            let get_cla = match policy.get_response_cla {
                GetResponseCla::FollowCommand => cla,
                GetResponseCla::Fixed(fixed) => fixed,
            };
            let Some(mut next) = get_response_for(get_cla, status) else {
                break;
            };
            // No room for a data byte: nothing can be fetched, so the 61xx is the caller's.
            if room == 0 {
                break;
            }
            next.le = next.le.map(|le| le.min(room));
            if rounds >= policy.max_get_response {
                return Err(Error::GetResponseLimit {
                    limit: policy.max_get_response,
                });
            }
            rounds += 1;
            let (next_status, next_len) = self.send(&next, Form::Short)?;
            sink.push(&self.rx[..next_len])?;
            status = next_status;
        }
        Ok(status)
    }

    /// Sends `command` as a chain: its data in pieces of at most `chunk` bytes, the chaining bit set in
    /// CLA and no Le, then the last command with the chaining bit cleared and the command's Le. Every
    /// command but the last must answer `9000`; the first that does not ends the chain and its status is
    /// returned, with its data in `sink`.
    ///
    /// The last command alone carries the Le, and so is the one a transport can refuse (an Le the short
    /// form cannot hold, an extended form over `max_command`): it is cut as short as it takes to fit,
    /// down to one byte, the piece before it taking what remains, and the refusal is found before the
    /// first byte is sent.
    ///
    /// Source: SP 800-73-5 Part 2 Table 24 and Appendix A.4.1; ISO/IEC 7816-4:2005 §5.1.1.1, which says
    /// nothing of the length of a piece.
    fn chain(
        &mut self,
        command: &Command<'_>,
        policy: &Policy,
        sink: &mut Sink<'_>,
    ) -> Result<StatusWord, Error<T::Error>> {
        let chunk = chain_chunk_len(&self.caps, policy)?;
        let data = command.data;
        let last_of = |len: usize| Command {
            cla: clear_chaining(command.cla),
            data: &data[data.len() - len..],
            ..*command
        };
        let natural = data.len() - data.len().saturating_sub(1) / chunk * chunk;
        let mut last_len = natural;
        while single_form(&last_of(last_len), &self.caps).is_err() {
            if last_len <= 1 {
                // Nothing fits: report the refusal of the command the cut at `chunk` makes.
                single_form(&last_of(natural), &self.caps)?;
            }
            last_len -= 1;
        }
        for piece in data[..data.len() - last_len].chunks(chunk) {
            let part = Command {
                cla: set_chaining(command.cla),
                data: piece,
                le: None,
                ..*command
            };
            let form = single_form(&part, &self.caps)?;
            let (status, data_len) = self.send(&part, form)?;
            if !status.is_success() {
                sink.push(&self.rx[..data_len])?;
                return Ok(status);
            }
            // The data of a 9000 to a non-final command is not part of the result: SP 800-73-5
            // Part 2 shows none (Appendix A.4.1 Response 1, "Absent").
        }
        self.complete(&last_of(last_len), policy, sink)
    }
}

impl<T: Transmit> Link<'_, '_, T> {
    /// Sends `command` as ENVELOPE commands: its extended-form encoding in segments of at most
    /// 255 bytes, each the data field of `CLA C2 00 00`. Every segment but the last must answer
    /// `9000`; the first that does not ends the exchange and its status is returned. The last
    /// carries the command's Le, and its response is handled as that of any command, except after `6Cxx`.
    ///
    /// A `6Cxx` to the last ENVELOPE refers to the command in the string: `6Cxx` aborts the process, and "the
    /// same command" may be re-issued with SW2 as its Le (ISO/IEC 7816-4:2005 §5.1.3). So the whole string is
    /// sent again, once, with Le = SW2 in it and on its last ENVELOPE; a card keeps nothing of a string it
    /// has answered, so the last ENVELOPE alone would be read as a new one.
    ///
    /// No segment ends exactly before the Le inside the string: where the cut would leave the two Le bytes
    /// alone, the last segment takes one data byte with them, or, where the transport cannot take three there,
    /// only the second Le byte. A card that receives a string cut there cannot tell it from one sent without its
    /// Le, which [`T0Driver`](crate::t0_driver::T0Driver) does (ISO/IEC 7816-3:2006 §12.2.8), and
    /// [`T0Card`](crate::t0_card::T0Card) would run the command too early. A transport that takes one byte of
    /// the string at a time cannot avoid it: a command with an Le is refused on it (`CommandTooLarge`).
    ///
    /// Everything that can be refused is refused before the first byte is sent.
    fn envelope(
        &mut self,
        command: &Command<'_>,
        policy: &Policy,
        sink: &mut Sink<'_>,
    ) -> Result<StatusWord, Error<T::Error>> {
        let (mut status, mut data_len, mut ended) = self.envelope_string(command)?;
        if let (true, true, StatusClass::WrongLength { exact_le }) =
            (ended, self.may_resend(command, policy), status.class())
        {
            let mut again = *command;
            again.le = Some(le_from_sw2(exact_le));
            (status, data_len, ended) = self.envelope_string(&again)?;
            if let StatusClass::WrongLength { exact_le } = status.class() {
                return Err(Error::RepeatedWrongLe { sw2: exact_le });
            }
        }
        if !ended {
            sink.push(&self.rx[..data_len])?;
            return Ok(status);
        }
        self.finish(command.cla, status, data_len, policy, sink)
    }

    /// Sends the string once. Returns the last response, and whether it was that of the last ENVELOPE: a
    /// segment not answered `9000` stops the string.
    fn envelope_string(
        &mut self,
        command: &Command<'_>,
    ) -> Result<(StatusWord, usize, bool), Error<T::Error>> {
        // The whole APDU in the extended form: this validates data (at most 65535) and Le.
        let total = command.encoded_len(Form::Extended)?;
        let piece_max = MAX_CHUNK_LEN.min(short_room(self.caps.max_command));
        if piece_max == 0 {
            return Err(Error::CommandTooLarge {
                needed: MIN_SPLIT_COMMAND,
                max: self.caps.max_command,
            });
        }
        // Segments of one byte end everywhere, so also before the Le.
        if command.le.is_some() && piece_max == 1 {
            return Err(Error::CommandTooLarge {
                needed: MIN_SPLIT_COMMAND + 2,
                max: self.caps.max_command,
            });
        }
        let mut piece = [0u8; MAX_CHUNK_LEN];
        let envelope = Command::new(command.cla, ENVELOPE_INS, 0, 0);
        // The last ENVELOPE carries the Le, which not every transport can take, and which may need the extended
        // form (an Le above 256), nine bytes longer than the short one: find the longest last segment the
        // transport takes, before the first byte is sent.
        let mut last_len = total - (total - 1) / piece_max * piece_max;
        if command.le.is_some() && last_len == 2 && piece_max >= 3 {
            last_len = 3;
        }
        let last_form = |len: usize, piece: &[u8]| {
            let last = Command {
                le: command.le,
                ..envelope.with_data(&piece[..len])
            };
            single_form(&last, &self.caps)
        };
        let first = last_len;
        // Two bytes in the last ENVELOPE would be the Le alone, however the length was arrived at.
        while (command.le.is_some() && last_len == 2) || last_form(last_len, &piece).is_err() {
            if last_len == 1 {
                // Nothing fits: report the refusal of the segment the cut at `piece_max` makes.
                last_form(first, &piece)?;
            }
            last_len -= 1;
        }

        let mut from = 0;
        // Where the Le begins in the string: no segment may end there.
        let le_at = command.le.map(|_| total - 2);
        // Segments of `piece_max`, then the rest minus the last segment, so the last is `last_len`.
        while total - from > last_len {
            let mut len = (total - from - last_len).min(piece_max);
            if le_at == Some(from + len) && len > 1 {
                len -= 1;
            }
            let part = &mut piece[..len];
            extended_segment(command, from, part);
            let (status, data_len) = self.send(&envelope.with_data(part), Form::Short)?;
            if !status.is_success() {
                return Ok((status, data_len, false));
            }
            from += len;
        }
        let part = &mut piece[..total - from];
        extended_segment(command, from, part);
        let last = Command {
            le: command.le,
            ..envelope.with_data(part)
        };
        let form = single_form(&last, &self.caps)?;
        let (status, data_len) = self.send(&last, form)?;
        Ok((status, data_len, true))
    }
}

/// The ENVELOPE instruction code, for the command APDU (the BER-TLV data object form is `C3`).
///
/// Source: ISO/IEC 7816-4:2005 §5.1.2 (Table 4.2: `C2`, `C3` ENVELOPE, §7.6.2); §7.6.2 (`C2`
/// carries "[part of] a command APDU").
const ENVELOPE_INS: u8 = 0xC2;

/// Writes into `out` the bytes `from..from + out.len()` of the extended-form encoding of
/// `command` (header, `00` and a two-byte Lc, the data, a two-byte Le if there is one), without
/// building the whole encoding. The command must have data and `from + out.len()` must not pass
/// the encoded length; both hold for the one caller, which has checked them.
///
/// Source: ISO/IEC 7816-4:2005 §5.1 (extended Lc and Le); ISO/IEC 7816-3:2006 §12.1.3 (cases 3E
/// and 4E). Checked against `apdu-core`'s encoder by the test
/// `traffic::the_envelope_segments_are_the_extended_encoding_of_the_command`.
fn extended_segment(command: &Command<'_>, from: usize, out: &mut [u8]) {
    let lc = u16::try_from(command.data.len())
        .unwrap_or(u16::MAX)
        .to_be_bytes();
    let head = [
        command.cla,
        command.ins,
        command.p1,
        command.p2,
        0,
        lc[0],
        lc[1],
    ];
    let le = command.le.map(|le| {
        let b = le.to_be_bytes();
        [b[2], b[3]]
    });
    for (slot, at) in out.iter_mut().zip(from..) {
        *slot = if at < head.len() {
            head[at]
        } else if let Some(&byte) = command.data.get(at - head.len()) {
            byte
        } else {
            let index = at - head.len() - command.data.len();
            le.and_then(|b| b.get(index).copied()).unwrap_or(0)
        };
    }
}

/// Header, three-byte Lc and a two-byte Le: what an extended chunk needs besides its data.
const EXTENDED_OVERHEAD: usize = HEADER_LEN + 3 + 2;
/// Header, one-byte Lc and a one-byte Le: what a short chunk needs besides its data.
const SHORT_OVERHEAD: usize = HEADER_LEN + 2;

/// Header, one-byte Lc and one data byte: the smallest command of a chain or ENVELOPE string.
const MIN_SPLIT_COMMAND: usize = HEADER_LEN + 2;

/// The data bytes a short piece of a split may carry under `max_command`: room is kept for an Le, which
/// only the last piece has (and which that piece is cut to leave), unless keeping it would leave no byte
/// of data at all.
fn short_room(max_command: usize) -> usize {
    match max_command.saturating_sub(SHORT_OVERHEAD) {
        0 => max_command.saturating_sub(HEADER_LEN + 1),
        room => room,
    }
}

/// The data bytes per command of a chain on a transport with `caps` under `policy`.
///
/// The policy's limit is clamped to 255 unless the transport is extended (then 65535), and then
/// to what `max_command` leaves after the header, Lc and Le (see [`short_room`]). A chunk above 255 goes extended, so
/// it is sized with the extended overhead; if the transport leaves no room for more than 255
/// extended, the chunk is short and sized with the short overhead.
///
/// Source: ISO/IEC 7816-4:2005 §5.1 and ISO/IEC 7816-3:2006 §12.1.3 for the two Lc encodings;
/// CCID 1.1 §5.1 for `max_command`; the policy field is [`Policy::chain_chunk_len`].
fn chain_chunk_len<E>(caps: &Capabilities, policy: &Policy) -> Result<usize, Error<E>> {
    if policy.chain_chunk_len == 0 {
        return Err(Error::Apdu(apdu_core::Error::InvalidChunkLen { len: 0 }));
    }
    let ceiling = if caps.extended {
        EXTENDED_MAX_LC
    } else {
        MAX_CHUNK_LEN
    };
    let want = policy.chain_chunk_len.min(ceiling);
    let extended_room = caps.max_command.saturating_sub(EXTENDED_OVERHEAD);
    let chunk = if want > MAX_CHUNK_LEN && extended_room > MAX_CHUNK_LEN {
        want.min(extended_room)
    } else {
        want.min(MAX_CHUNK_LEN).min(short_room(caps.max_command))
    };
    if chunk == 0 {
        return Err(Error::CommandTooLarge {
            needed: MIN_SPLIT_COMMAND,
            max: caps.max_command,
        });
    }
    Ok(chunk)
}

/// SW2 of `61xx` or `6Cxx` as an Le: `00` is 256.
///
/// Source: SP 800-73-5 Part 2 Table 24 comment and §4.2.6 (`61 00` means 256 or more bytes);
/// ISO/IEC 7816-4:2005 §5.1.3 for `6Cxx` and `61xx` (SW2 is a short Le, `00` meaning 256, ISO/IEC 7816-3:2006 §12.2.3).
fn le_from_sw2(sw2: u8) -> u32 {
    if sw2 == 0 { 256 } else { u32::from(sw2) }
}

/// Sends `command` and returns the complete response: data of every response in order, and the
/// final status word.
///
/// 1. The form is chosen from the data length, Le and the transport's [`Capabilities`]: short if
///    it fits, else extended if the transport takes it and [`Policy::short_fields_only`] is not set, else a CHAIN (when the policy allows):
///    the CLA chaining bit set on every command but the last, data in chunks of at most 255
///    bytes (fewer if `max_command` is small; more, in the extended form, only if the transport
///    is extended and [`Policy::chain_chunk_len`] allows it), Le only on the last. If a command of the chain
///    other than the last does not answer `9000`, the chain stops there, the rest is not sent and
///    that status is returned.
/// 2. `6Cxx` on the final command: the same command is resent once with Le = SW2 (`00` meaning
///    256), unless [`WrongLe::Report`], the transport's reader resolves it, or the command had no
///    Le. A second `6Cxx` is [`Error::RepeatedWrongLe`]. A T=0 reader at an APDU level can pass up the
///    `6Cxx` that answered its OWN GET RESPONSE (ISO/IEC 7816-3:2006 §12.2.5 case 4S.3), which looks the
///    same, so the resend then repeats an executed command; [`WrongLe::Report`] is the way out.
/// 3. `61xx`: GET RESPONSE with Le = SW2 (`00` meaning 256) is sent, its data appended, until the
///    status is not `61xx`, at most [`Policy::max_get_response`] times. Not done when
///    [`Capabilities::reader_resolves`] is set. Le is at most [`Capabilities::max_response`] less the two
///    status bytes; where that leaves nothing, no GET RESPONSE is sent and the `61xx` is returned.
///
/// Any status other than `9000` that is not handled above is returned in the [`Response`], not as
/// an error. Which steps may be repeated safely is in the crate README.
///
/// Source: SP 800-73-5 Part 2 §3 and Table 2 (chaining), Table 24 and Appendix A.3 and A.4.1
/// (chained GENERAL AUTHENTICATE, `61 08` followed by `00 C0 00 00 08`); CCID 1.1 §7.3 (who sends
/// GET RESPONSE at each exchange level); `6Cxx`, `61xx` and chaining are ISO/IEC 7816-4:2005 §5.1.3 and
/// §5.1.1.1, GET RESPONSE is §7.6.1.
///
/// # Errors
///
/// [`Error::Transport`] with the transport's own error; [`Error::Apdu`] and
/// [`Error::CommandTooLarge`] when the command cannot be encoded for this transport;
/// [`Error::ChainingNotAllowed`]; [`Error::OutputFull`]; [`Error::GetResponseLimit`];
/// [`Error::RepeatedWrongLe`]; [`Error::TransportLength`]; [`Error::LogicalChannelNotAllowed`].
pub fn exchange<'o, T: Transmit>(
    transport: &mut T,
    command: &Command<'_>,
    policy: &Policy,
    buffers: Buffers<'_>,
    out: &'o mut [u8],
) -> Result<Response<'o>, Error<T::Error>> {
    exchange_noting(transport, command, policy, buffers, out, &mut None)
}

/// [`exchange`], also setting `answered` to the status the card gave the command itself: that of
/// the only command, or of the last piece of a chain or ENVELOPE string, after a `6Cxx` resend and
/// before any GET RESPONSE. It stays `None` when the last piece was not answered, as when an earlier
/// piece ends the split. It is set even where an error follows.
pub(crate) fn exchange_noting<'o, T: Transmit>(
    transport: &mut T,
    command: &Command<'_>,
    policy: &Policy,
    buffers: Buffers<'_>,
    out: &'o mut [u8],
    answered: &mut Option<StatusWord>,
) -> Result<Response<'o>, Error<T::Error>> {
    if !policy.channels.allows(command.cla) {
        let channel = Class::decode(command.cla).channel().unwrap_or(0);
        return Err(Error::LogicalChannelNotAllowed { channel });
    }
    let mut caps = transport.capabilities();
    caps.extended &= !policy.short_fields_only;
    let Buffers {
        command: tx,
        response: rx,
    } = buffers;
    let mut link = Link {
        transport,
        caps,
        tx,
        rx,
        answered,
    };
    let mut sink = Sink { buf: out, len: 0 };
    let status = match single_form(command, &caps) {
        Ok(_) => link.complete(command, policy, &mut sink)?,
        Err(error) => {
            // Chaining helps only when the data is what does not fit; an Le that no form takes
            // is no better on a chain.
            let without_le = Command {
                le: None,
                ..*command
            };
            let data_is_the_problem =
                !command.data.is_empty() && single_form(&without_le, &caps).is_err();
            // A chain and ENVELOPE can both end on less data than the command has, so splitting also helps when
            // the Le fits beside one byte of data although not beside all of it.
            let split_helps = command.data.len() >= 2
                && single_form(&command.with_data(&command.data[..1]), &caps).is_ok();
            if !data_is_the_problem && !split_helps {
                return Err(error.into());
            }
            if policy.chaining == Chaining::Never {
                return Err(Error::ChainingNotAllowed {
                    data_len: command.data.len(),
                });
            }
            match policy.oversize {
                Oversize::Chain => link.chain(command, policy, &mut sink)?,
                Oversize::Envelope => link.envelope(command, policy, &mut sink)?,
            }
        }
    };
    Ok(sink.into_response(status))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn le_from_sw2_maps_zero_to_256() {
        assert_eq!(le_from_sw2(0), 256);
        assert_eq!(le_from_sw2(8), 8);
        assert_eq!(le_from_sw2(255), 255);
    }

    #[test]
    fn short_form_wins_when_it_fits_even_on_an_extended_transport() {
        let data = [0u8; 255];
        let cmd = Command::new(0, 1, 2, 3).with_data(&data).with_le(256);
        assert_eq!(
            single_form(&cmd, &Capabilities::EXTENDED_APDU),
            Ok(Form::Short)
        );
    }

    #[test]
    fn a_256_byte_command_is_extended_only_where_the_transport_allows() {
        let data = [0u8; 256];
        let cmd = Command::new(0, 1, 2, 3).with_data(&data);
        assert_eq!(
            single_form(&cmd, &Capabilities::EXTENDED_APDU),
            Ok(Form::Extended)
        );
        assert!(single_form(&cmd, &Capabilities::SHORT_APDU).is_err());
    }

    #[test]
    fn an_extended_command_over_max_command_is_too_large_not_an_encode_error() {
        let data = [0u8; 300];
        let cmd = Command::new(0, 1, 2, 3).with_data(&data);
        let caps = Capabilities::EXTENDED_APDU.with_max_command(100);
        assert_eq!(
            single_form(&cmd, &caps),
            Err(FormError::TooLarge {
                needed: 4 + 3 + 300,
                max: 100
            })
        );
    }

    #[test]
    fn sink_refuses_a_piece_that_does_not_fit_and_keeps_what_it_has() {
        let mut buf = [0u8; 4];
        let mut sink = Sink {
            buf: &mut buf,
            len: 0,
        };
        sink.push::<()>(&[1, 2, 3]).unwrap();
        assert_eq!(
            sink.push::<()>(&[4, 5]),
            Err(Error::OutputFull { capacity: 4 })
        );
        sink.push::<()>(&[4]).unwrap();
        assert_eq!(sink.into_response(StatusWord::SUCCESS).data, [1, 2, 3, 4]);
    }
}
