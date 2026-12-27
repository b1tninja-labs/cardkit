//! What the caller allows the exchange to do.

use apdu_core::{CardCapabilities, ChannelSupport, StatedCapabilities};

/// Whether a command whose data does not fit one APDU may be sent as a chain.
///
/// Source: SP 800-73-5 Part 2 Table 2 and §3 (only commands marked "Yes" in the Command Chaining
/// column support chaining, "as defined in \[ISO7816\]"); Appendix A.3 and A.4.1 (the chained
/// GENERAL AUTHENTICATE). Whether a given card command supports chaining is the caller's
/// knowledge, not this crate's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chaining {
    /// Never chain: a command that needs it fails with
    /// [`Error::ChainingNotAllowed`](crate::Error::ChainingNotAllowed) and nothing is sent.
    Never,
    /// Chain when the data does not fit one short APDU and the transport cannot take it extended
    /// (or the extended APDU exceeds the transport's command limit).
    WhenNeeded,
}

/// How a command whose data does not fit one APDU on the transport is split, when
/// [`Chaining`] allows splitting at all.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.1.1 (command chaining: "transmitting a data string too long for
/// a single command") and §7.6.2 (the ENVELOPE command "transmits [part of] either a command APDU
/// or a BER-TLV data object that otherwise could not be transmitted by the available transmission
/// protocol"); ISO/IEC 7816-3:2006 §12.2.7 and §12.2.8 (cases 3E.2 and 4E.2: an extended command
/// APDU with Nc above 255 is split into segments of less than 256 bytes in the data field of
/// consecutive ENVELOPE commands). The two are different mechanisms; which one a card takes is the
/// card's, so the caller chooses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Oversize {
    /// Command chaining: the same command, its data cut in chunks, CLA bit 5 set on all but the
    /// last. This is the PIV mechanism (SP 800-73-5 Part 2 Table 2, Table 24).
    Chain,
    /// ENVELOPE (INS `C2`): the whole command APDU is encoded in the extended form and carried,
    /// 255 bytes at a time, in the data fields of consecutive ENVELOPE commands; the response
    /// APDU is the response to the last one. See [`Policy::oversize`] for the details this crate
    /// had to decide because the standard does not.
    Envelope,
}

/// What to do when a command is answered `6Cxx`.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.3 (`6Cxx` aborts the process; the same command "may" be re-issued with SW2 as a
/// short Le), ISO/IEC 7816-3:2006 §12.2.3. SP 800-73-5 Part 2 never mentions `6Cxx`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WrongLe {
    /// Resend the same command once with Le = SW2 (`00` meaning 256). `6Cxx` means the card aborted
    /// the process with non-volatile memory unchanged (ISO/IEC 7816-4:2005 §5.1.3), so the first
    /// attempt did not complete; see the crate README for what the standard leaves open. That does not
    /// hold for a `6Cxx` that a T=0 reader passes up from its own GET RESPONSE (ISO/IEC 7816-3:2006
    /// §12.2.5 case 4S.3): the command has run, and the host cannot tell.
    Resend,
    /// Return the `6Cxx` status to the caller and send nothing more.
    Report,
}

/// The class byte of the GET RESPONSE command.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.3 (after `61XX` GET RESPONSE may be issued with the same CLA) and §7.6.1
/// (Table 81, CLA as in §5.1.1); SP 800-73-5 Part 2 Appendix A.4.1 Command 3 (CLA `00`), §4.2.6
/// (`00 C0 00 00 00` after a secure-messaging command whose CLA is `0C`); CCID 1.1 §5.1
/// `bClassGetResponse` and §6.1.10 (`FFh` echoes the class byte of the APDU, any other value
/// forces it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GetResponseCla {
    /// The CLA of the command just sent, unchanged. This is the rule of ISO/IEC 7816-4:2005
    /// §5.1.3 and CCID's `FFh` behaviour. The last command of a chain already has the chaining
    /// bit cleared, so a chain gives `00` after `10`...`00` and `0C` after `1C`...`0C`. For a
    /// plain `00` command it equals the `00` of SP 800-73-5 Part 2; for secure messaging (`0C`)
    /// Part 2 shows `00`, so use [`Fixed`](Self::Fixed) there.
    FollowCommand,
    /// Always this CLA, whatever the command used.
    Fixed(u8),
}

/// The default for [`Policy::max_get_response`]: 256 GET RESPONSE commands.
///
/// With 256 bytes per response (`61 00`), 1 + 255 responses carry 65536 bytes, so the default
/// suffices for a 64 KiB object. Source: SP 800-73-5 Part 2 §4.2.6 (`61 00` means 256 more bytes);
/// the bound itself is this crate's.
pub const DEFAULT_MAX_GET_RESPONSE: usize = 256;

/// The default for [`Policy::chain_chunk_len`]: 255, the largest short Lc.
///
/// Source: SP 800-73-5 Part 2 §4.2.4 ("the first APDU contains the first 255 bytes"), Table 24
/// (`Lc = 'FF'` on the first command of a chain).
pub const DEFAULT_CHAIN_CHUNK_LEN: usize = 255;

/// The caller's rules for one [`exchange`](crate::exchange).
///
/// Source: layers.md §2 (`apdu-exchange` row). Each field cites its own source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// May the command be chained. See [`Chaining`].
    pub chaining: Chaining,
    /// What to do after `6Cxx`. See [`WrongLe`].
    pub wrong_le: WrongLe,
    /// At most this many GET RESPONSE commands per exchange; one more `61xx` is
    /// [`Error::GetResponseLimit`](crate::Error::GetResponseLimit). `0` forbids GET RESPONSE.
    pub max_get_response: usize,
    /// The CLA of GET RESPONSE. See [`GetResponseCla`].
    pub get_response_cla: GetResponseCla,
    /// The data bytes per command of a chain, when the exchange chains: the largest chunk the
    /// caller will accept. Default [`DEFAULT_CHAIN_CHUNK_LEN`] (255), which keeps every chained
    /// command a short APDU.
    ///
    /// A value above 255 takes effect only on a transport that declares
    /// [`Capabilities::extended`](crate::Capabilities::extended): the chunks then go in the
    /// extended form (`00` + two-byte Lc), as large as this value, `max_command` less the extended
    /// header, Lc and Le, and 65535 allow. On a short-only transport the value is clamped to 255.
    /// `0` is [`Error::Apdu`](crate::Error::Apdu) with `InvalidChunkLen`, nothing sent.
    ///
    /// This is a limit on the chunk of a chain, not a switch to chaining: a command that fits one
    /// APDU on the transport is still sent as one, short if it fits, else extended.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1 (extended Lc and Le, for a card that states the capability
    /// in the third software function table, Table 88, in its historical bytes or EF.ATR; see
    /// [`Policy::for_card`]) and §5.1.1.1 (chaining; read 2026-12-15: it says nothing of the
    /// length of a chunk and does not forbid the extended form in a chain); ISO/IEC 7816-3:2006
    /// §12.1.3 (cases 3E and 4E). The chunk limit is this crate's policy, not the standard's.
    /// SP 800-73-5 Part 2 never mentions extended length, so the PIV default stays at 255.
    pub chain_chunk_len: usize,
    /// Which mechanism splits a command that does not fit one APDU. See [`Oversize`]; default
    /// [`Oversize::Chain`].
    ///
    /// With [`Oversize::Envelope`] the command is sent as ENVELOPE commands (`CLA C2 00 00 Lc
    /// segment`), the segments being consecutive pieces of the command's extended-form encoding,
    /// each at most 255 bytes (ISO/IEC 7816-3:2006 §12.2.7: "less than 256 bytes"). Every segment
    /// but the last must answer `9000` (the card "shall be ready to receive further ENVELOPE
    /// commands"); a first `6D00` means ENVELOPE is not supported and is returned unchanged
    /// (§12.2.7), and so is any other status. The last ENVELOPE carries the command's Le, and its
    /// response is the response to the whole command, followed by `61xx` as for any command; after a
    /// `6Cxx`, [`WrongLe::Resend`] sends the whole string again with Le = SW2. [`Chaining::Never`] forbids this splitting too. The standard does not say, so this
    /// crate decides: CLA is the command's CLA unchanged, P1 and P2 are `00`, no empty ENVELOPE
    /// ends the string, and the Le of the command is also the Le of the last ENVELOPE. A command
    /// that fits one APDU is never wrapped.
    ///
    /// Source: ISO/IEC 7816-4:2005 §7.6.2 (ENVELOPE, INS `C2`; Table 82 is read only by position,
    /// its columns are scrambled by the extraction); ISO/IEC 7816-3:2006 §12.2.7, §12.2.8.
    pub oversize: Oversize,
    /// Send only short length fields, whatever the transport takes: `exchange` then behaves as if
    /// [`Capabilities::extended`](crate::Capabilities::extended) were false. Default `false`.
    ///
    /// In [`exchange`](crate::exchange) it does not restrict [`Oversize::Envelope`], whose segments are
    /// short APDUs that carry an extended one ([`Policy::for_card`] does). [`t0_driver`](crate::t0_driver)
    /// refuses, before anything is sent, a command of case 2E, 3E or 4E (Ne above 256 or Nc above 255),
    /// the ENVELOPE cases 3E.2 and 4E.2 among them.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1 (a card that does not state extended Lc and Le "handles only
    /// short length fields"); ISO/IEC 7816-3:2006 §12.1.3 (cases 2E, 3E and 4E apply to cards stating
    /// the capability).
    pub short_fields_only: bool,
    /// The logical channels a command may refer to. A command whose class byte refers to another is
    /// refused with nothing sent, by [`exchange`](crate::exchange) and by
    /// [`t0_driver`](crate::t0_driver). The default,
    /// [`ChannelSupport::FurtherInterindustry`], refuses nothing; [`Policy::for_card`] narrows it. The
    /// class of [`GetResponseCla::Fixed`] is the caller's and is not checked.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1.1.2.
    pub channels: ChannelSupport,
}

impl Policy {
    /// Chain when needed, resend once after `6Cxx`, at most [`DEFAULT_MAX_GET_RESPONSE`] GET
    /// RESPONSE commands, GET RESPONSE class following the command.
    pub const DEFAULT: Self = Self {
        chaining: Chaining::WhenNeeded,
        wrong_le: WrongLe::Resend,
        max_get_response: DEFAULT_MAX_GET_RESPONSE,
        get_response_cla: GetResponseCla::FollowCommand,
        chain_chunk_len: DEFAULT_CHAIN_CHUNK_LEN,
        oversize: Oversize::Chain,
        short_fields_only: false,
        channels: ChannelSupport::FurtherInterindustry,
    };

    /// The same policy with another chaining rule.
    #[must_use]
    pub const fn with_chaining(mut self, chaining: Chaining) -> Self {
        self.chaining = chaining;
        self
    }

    /// The same policy with another `6Cxx` rule.
    #[must_use]
    pub const fn with_wrong_le(mut self, wrong_le: WrongLe) -> Self {
        self.wrong_le = wrong_le;
        self
    }

    /// The same policy with another GET RESPONSE bound.
    #[must_use]
    pub const fn with_max_get_response(mut self, max_get_response: usize) -> Self {
        self.max_get_response = max_get_response;
        self
    }

    /// The same policy with another GET RESPONSE class rule.
    #[must_use]
    pub const fn with_get_response_cla(mut self, get_response_cla: GetResponseCla) -> Self {
        self.get_response_cla = get_response_cla;
        self
    }

    /// The same policy with another chain chunk limit. See [`Policy::chain_chunk_len`].
    #[must_use]
    pub const fn with_chain_chunk_len(mut self, chain_chunk_len: usize) -> Self {
        self.chain_chunk_len = chain_chunk_len;
        self
    }

    /// The same policy restricted to short length fields or not. See
    /// [`Policy::short_fields_only`].
    #[must_use]
    pub const fn with_short_fields_only(mut self, short_fields_only: bool) -> Self {
        self.short_fields_only = short_fields_only;
        self
    }

    /// The same policy limited to some logical channels. See [`Policy::channels`].
    #[must_use]
    pub const fn with_channels(mut self, channels: ChannelSupport) -> Self {
        self.channels = channels;
        self
    }

    /// The same policy narrowed to what a card states in its third software function table, for
    /// example `Historical::parse(atr.historical_bytes())?.card_capabilities()`. Nothing is widened,
    /// and nothing applies this unless the caller does: [`Policy::DEFAULT`] does not read the card.
    /// A card that also has a table in EF.ATR is for [`Policy::for_stated`]; this is that with no
    /// EF.ATR.
    ///
    /// A card that states nothing (no such table) supports none of the three: pass `third_table: 0`
    /// to hold it to that. Real cards may chain without saying so (SP 800-73-5 Part 2 Table 2
    /// requires it of PIV commands without reference to the historical bytes), so what to do when the
    /// table is absent is the caller's choice.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1, §5.1.1.1, §5.1.1.2, §8.1.1.2.7 Table 88.
    #[must_use]
    pub const fn for_card(self, card: CardCapabilities) -> Self {
        self.for_stated(StatedCapabilities::from_sources(Some(card), None))
    }

    /// The same policy narrowed to what a card states in its historical bytes, its EF.ATR or both,
    /// as [`StatedCapabilities::from_sources`] combines them.
    ///
    /// * No extended Lc and Le: [`short_fields_only`](Self::short_fields_only), and
    ///   [`Oversize::Envelope`] becomes [`Oversize::Chain`], because what ENVELOPE carries here is an
    ///   extended APDU (ISO/IEC 7816-3:2006 §12.1.3: cases 2E, 3E and 4E apply to cards stating the
    ///   capability).
    /// * No command chaining, and the oversize mechanism (after the rule above) is
    ///   [`Oversize::Chain`]: [`Chaining::Never`]. With [`Oversize::Envelope`] the chaining rule is
    ///   left alone, ENVELOPE not being command chaining. [`t0_driver`](crate::t0_driver) reads
    ///   [`chaining`](Self::chaining) as its permission for ENVELOPE, so a caller of it sets
    ///   [`Oversize::Envelope`] before calling this.
    /// * Logical channels: [`channels`](Self::channels) is narrowed to the card's. Where the two
    ///   places disagree (`channels` is `None`) it is left as it was.
    ///
    /// Source: ISO/IEC 7816-4:2005 §5.1, §5.1.1.1, §5.1.1.2, §8.1.1.2.7 Table 88.
    #[must_use]
    pub const fn for_stated(mut self, card: StatedCapabilities) -> Self {
        if !card.extended_lc_and_le {
            self.short_fields_only = true;
            self.oversize = Oversize::Chain;
        }
        if !card.command_chaining && matches!(self.oversize, Oversize::Chain) {
            self.chaining = Chaining::Never;
        }
        if let Some(channels) = card.channels {
            if (channels as u8) < (self.channels as u8) {
                self.channels = channels;
            }
        }
        self
    }

    /// The same policy with another splitting mechanism. See [`Policy::oversize`].
    #[must_use]
    pub const fn with_oversize(mut self, oversize: Oversize) -> Self {
        self.oversize = oversize;
        self
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::DEFAULT
    }
}
