//! What a transport reports about itself.

/// The limits and the resolution level of a [`Transmit`](crate::Transmit) transport.
///
/// Source: CCID 1.1 §5.1 (`dwMaxCCIDMessageLength`: "between 261 + 10 (header) and 65544 + 10"
/// for the extended APDU level, so the largest short command APDU is 261 bytes and the largest
/// extended one 65544); CCID 1.1 §5.1 `dwFeatures` (exchange level: character, TPDU, short APDU,
/// extended APDU).
///
/// [`Capabilities::default`] is the conservative one: a short-APDU transport that does NOT
/// resolve `61xx` and `6Cxx`, so the host does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capabilities {
    /// Largest encoded command APDU the transport accepts, in bytes (header, Lc, data and Le).
    ///
    /// Source: CCID 1.1 §5.1 (`dwMaxCCIDMessageLength`); 261 is 4 + 1 + 255 + 1.
    pub max_command: usize,
    /// Largest response APDU the transport returns, in bytes (data and `SW1 SW2`).
    ///
    /// GET RESPONSE asks for at most this less two bytes.
    ///
    /// Source: CCID 1.1 §5.1; 258 is 256 data bytes and the status word.
    pub max_response: usize,
    /// Whether the transport carries extended-length APDUs (`00` + two-byte Lc and Le).
    ///
    /// Source: CCID 1.1 §3.2.2 and §5.1 (`dwFeatures` extended APDU level); the encoding is
    /// ISO/IEC 7816-4:2005 §5.1 and ISO/IEC 7816-3:2006 §12.1.3, implemented by `apdu-core`. The standard allows extended fields
    /// only for a card that states the capability (historical bytes or EF.ATR); that is not the
    /// transport's to know, see [`Policy::for_card`](crate::Policy::for_card).
    pub extended: bool,
    /// Whether the reader itself resolves `61xx` (GET RESPONSE) and `6Cxx` (wrong Le), so the
    /// host must NOT repeat it.
    ///
    /// True only where the transport is known to hand up neither status. A CCID at an APDU level is not
    /// such a case: it may resolve them (CCID 1.1 §7.3, T=0 case 4) but passes a T=1 card's `61xx` on
    /// (ISO/IEC 7816-3:2006 §12.3.5). Leaving this false costs nothing when the reader already resolved
    /// the status, because the host then sees `9000` and sends nothing more. The same holds through PC/SC,
    /// whose capability list has no exchange level (PC/SC Part 3 §3.1.1.2, Part 10 §2.6.14).
    pub reader_resolves: bool,
}

impl Capabilities {
    /// A short-APDU transport that leaves `61xx` and `6Cxx` to the host.
    ///
    /// Source: CCID 1.1 §5.1 (261 and 258 are the short APDU maxima: 4 + 1 + 255 + 1 and 256 + 2).
    pub const SHORT_APDU: Self = Self {
        max_command: 261,
        max_response: 258,
        extended: false,
        reader_resolves: false,
    };

    /// An extended-APDU transport that leaves `61xx` and `6Cxx` to the host.
    ///
    /// Source: CCID 1.1 §5.1 (`dwMaxCCIDMessageLength` upper bound 65544 + 10, where 65544 is
    /// 4 + 3 + 65535 + 2); the response maximum 65538 is 65536 + 2 (ISO/IEC 7816-4 clause 5, not
    /// in corpus).
    pub const EXTENDED_APDU: Self = Self {
        max_command: 65_544,
        max_response: 65_538,
        extended: true,
        reader_resolves: false,
    };

    /// The same capabilities with a different command limit.
    #[must_use]
    pub const fn with_max_command(mut self, max_command: usize) -> Self {
        self.max_command = max_command;
        self
    }

    /// The same capabilities with a different response limit.
    #[must_use]
    pub const fn with_max_response(mut self, max_response: usize) -> Self {
        self.max_response = max_response;
        self
    }

    /// The same capabilities with extended-length support switched on or off.
    #[must_use]
    pub const fn with_extended(mut self, extended: bool) -> Self {
        self.extended = extended;
        self
    }

    /// The same capabilities with the reader resolving `61xx` and `6Cxx` or not.
    ///
    /// Source: see [`reader_resolves`](Self::reader_resolves).
    #[must_use]
    pub const fn with_reader_resolves(mut self, reader_resolves: bool) -> Self {
        self.reader_resolves = reader_resolves;
        self
    }
}

impl Default for Capabilities {
    fn default() -> Self {
        Self::SHORT_APDU
    }
}
