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
/// Source: ISO/IEC 7816-4 clause 5 (not in corpus). SP 800-73-5 Part 2 never mentions `6Cxx`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WrongLe {
    /// Resend the same command once with Le = SW2 (`00` meaning 256). This executes the command
    /// a second time unless the card rejected it before acting; see the crate README.
    Resend,
    /// Return the `6Cxx` status to the caller and send nothing more.
    Report,
}

/// The class byte of the GET RESPONSE command.
///
/// Source: SP 800-73-5 Part 2 Appendix A.4.1 Command 3 (CLA `00`), §4.2.6 (`00 C0 00 00 00` after
/// a secure-messaging command whose CLA is `0C`); CCID 1.1 §5.1 `bClassGetResponse` and §6.1.10
/// (`FFh` echoes the class byte of the APDU, any other value forces it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GetResponseCla {
    /// The CLA of the command just sent with the chaining bit cleared (`10` gives `00`, `1C`
    /// gives `0C`). This is CCID's `FFh` behaviour. For a plain `00` command it equals the
    /// `00` of SP 800-73-5 Part 2; for secure messaging (`0C`) Part 2 shows `00`, so use
    /// [`Fixed`](Self::Fixed) there.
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
}

impl Policy {
    /// Chain when needed, resend once after `6Cxx`, at most [`DEFAULT_MAX_GET_RESPONSE`] GET
    /// RESPONSE commands, GET RESPONSE class following the command.
    pub const DEFAULT: Self = Self {
        chaining: Chaining::WhenNeeded,
        wrong_le: WrongLe::Resend,
        max_get_response: DEFAULT_MAX_GET_RESPONSE,
        get_response_cla: GetResponseCla::FollowCommand,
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
}

impl Default for Policy {
    fn default() -> Self {
        Self::DEFAULT
    }
}
