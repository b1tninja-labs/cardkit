//! What the caller allows the exchange to do.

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

/// What to do when a command is answered `6Cxx`.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.3 (`6Cxx` aborts the process; the same command "may" be re-issued with SW2 as a
/// short Le), ISO/IEC 7816-3:2006 §12.2.3. SP 800-73-5 Part 2 never mentions `6Cxx`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WrongLe {
    /// Resend the same command once with Le = SW2 (`00` meaning 256). `6Cxx` means the card aborted
    /// the process with non-volatile memory unchanged (ISO/IEC 7816-4:2005 §5.1.3), so the first
    /// attempt did not complete; see the crate README for what the standard leaves open.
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
    /// Source: ISO/IEC 7816-4:2005 §5.1 (extended Lc, `[unread]` for the card's own limit on it,
    /// which a card states in its historical bytes or EF.ATR and this crate does not read) and
    /// §5.1.1.1 (chaining, `[unread]`: whether every command of a chain may use the extended
    /// form is not established here); ISO/IEC 7816-3:2006 §12.1.3 (cases 3E and 4E).
    /// SP 800-73-5 Part 2 never mentions extended length, so the PIV default stays at 255.
    pub chain_chunk_len: usize,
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
}

impl Default for Policy {
    fn default() -> Self {
        Self::DEFAULT
    }
}
