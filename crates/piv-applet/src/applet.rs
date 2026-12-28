//! The applet state machine.

use core::fmt;

use apdu_core::{
    CardChannels, Class, Command, Error, GET_RESPONSE_INS, MANAGE_CHANNEL_INS, MAX_CHANNEL,
    Response, SecureMessaging, StatusWord, channel_capability_bits, on_basic_channel,
};
use piv_model::{
    Access, DISCOVERY_AID_LEN, DataObject, KeyRef, PIV_AID, PIV_AID_TRUNCATED, PIV_RID, PUK_LEN,
    PinUsagePolicy, ResponseWrapper, StatusWord as PivStatus, header, tag::discovery,
};

use crate::admin::Exchange;
use crate::backend::{KeyBackend, NoKeys};
use crate::keys::{Chain, MAX_CHAINED_DATA_LEN, MAX_COMPUTED_LEN};
use crate::pending::{MAX_HEADER_LEN, MAX_RESPONSE_DATA_LEN, Pending};
use crate::pin::{Pin, PinConfigError, Puk, PukConfigError};
use crate::store::{NoStore, ObjectStore};
use crate::wipe::wipe;

/// The longest value a configured object may have, 65,535 bytes: the longest that this applet's `53 82 HH LL`
/// header can state. A response over 256 data bytes is delivered by `61 xx` and GET RESPONSE.
///
/// ITU-T X.690 (02/2021) §8.1.3.5 (the long form of the length); SP 800-73-5 Part 2 §3.1.2 (tag `53`).
pub const MAX_OBJECT_VALUE_LEN: usize = 0xFFFF;

/// The length of the application property template this applet returns: `61 16`, `4F 0B` and the 11-byte
/// AID, `79 07`, `4F 05` and the 5-byte RID.
pub const APT_LEN: usize = 24;

/// The length of [`DISCOVERY_OBJECT`]: `7E 12`, `4F 0B` and the 11-byte AID, `5F 2F 02` and the two bytes
/// of the PIN Usage Policy.
///
/// SP 800-73-5 Part 1 §3.3.2 (the encoding, `7E 12`).
pub const DISCOVERY_LEN: usize = 20;

/// The PIN Usage Policy of this applet, `40 00`. First byte: only bit 7, the PIV Card Application PIN
/// satisfies the access control rules; bits 6 (Global PIN), 5 (OCC), 4 (VCI) and 3 (VCI without pairing
/// code) are zero because none of them is built. Second byte: RFU and `00` when bit 6 is zero.
///
/// SP 800-73-5 Part 1 §3.3.2 and Table 1.
const PIN_USAGE_POLICY: [u8; 2] = [0x40, 0x00];

/// Yubico's GET VERSION, known only to [`PivApplet::with_yubikey_compatibility`].
const GET_VERSION_INS: u8 = 0xFD;

/// The Discovery Object GET DATA of `7E` returns from an applet given [`PivApplet::with_discovery`] and a
/// PIN: tag `7E` holding `4F` (the PIV Card Application AID) and `5F2F` (the PIN Usage Policy, `40 00`: the
/// PIV Card Application PIN alone). It is public so that an issuer can cover these bytes with its Security
/// Object.
///
/// SP 800-73-5 Part 1 §3.3.2 (the encoding and the policy bytes; the Security Object); Part 2 §3.1.2 (the
/// response data field is this TLV itself, not inside `53`).
pub const DISCOVERY_OBJECT: [u8; DISCOVERY_LEN] = discovery_object();

/// Builds [`DISCOVERY_OBJECT`]. SP 800-73-5 Part 1 §3.3.2.
const fn discovery_object() -> [u8; DISCOVERY_LEN] {
    let Ok(policy) = PinUsagePolicy::from_bytes(PIN_USAGE_POLICY) else {
        panic!("the reserved bits of the PIN Usage Policy are set");
    };
    let [first, second] = policy.bytes();
    let [tag_high, tag_low] = discovery::PIN_USAGE_POLICY.to_be_bytes();
    let mut object = [0; DISCOVERY_LEN];
    object[0] = 0x7E;
    object[1] = 0x12;
    object[2] = discovery::AID;
    object[3] = DISCOVERY_AID_LEN;
    let mut i = 0;
    while i < PIV_AID.len() {
        object[4 + i] = PIV_AID[i];
        i += 1;
    }
    object[15] = tag_high;
    object[16] = tag_low;
    object[17] = 2;
    object[18] = first;
    object[19] = second;
    object
}

/// The largest response APDU this applet writes: 256 data bytes and the status word. A caller's output buffer
/// of this size never causes [`apdu_core::Error::BufferTooSmall`].
pub const MAX_RESPONSE_LEN: usize = 258;

/// The logical channels of this card, the basic one included: every number the class byte can name.
///
/// ISO/IEC 7816-4:2005 §5.1.1 (Tables 2 and 3), §7.1.2 (channels 1 to 19).
pub const LOGICAL_CHANNELS: usize = MAX_CHANNEL as usize + 1;

/// The logical channel bits of the third software function table that describes this card: a number
/// assigned by the card or the interface device, eight or more channels. Whoever writes the historical
/// bytes of the Answer-to-Reset (or EF.ATR) for this applet puts them there; without them a host is
/// to use the basic channel only.
///
/// ISO/IEC 7816-4:2005 §5.1.1.2, §8.1.1.2.7 (Table 88).
pub const CHANNEL_CAPABILITY_BITS: u8 = channel_capability_bits(LOGICAL_CHANNELS);

/// Interindustry status words that SP 800-73-5 does not define.
pub(crate) mod word {
    use apdu_core::StatusWord;

    /// `67 00`: wrong length. ISO/IEC 7816-3:2006 §12.2.1, Table 14.
    pub const WRONG_LENGTH: StatusWord = StatusWord(0x6700);
    /// `68 84`: command chaining is not supported. ISO/IEC 7816-4:2005 §5.1.1.1 and §5.1.3, Table 6.
    pub const CHAINING_NOT_SUPPORTED: StatusWord = StatusWord(0x6884);
    /// `69 85`: conditions of use not satisfied. ISO/IEC 7816-4:2005 §5.1.3, Table 6.
    pub const CONDITIONS_NOT_SATISFIED: StatusWord = StatusWord(0x6985);
    /// `6D 00`: invalid or not supported instruction code. ISO/IEC 7816-3:2006 §12.2.1, Table 14.
    pub const INS_NOT_SUPPORTED: StatusWord = StatusWord(0x6D00);
    /// `6E 00`: class not supported. ISO/IEC 7816-4:2005 §5.1.3, Table 5; not in ISO/IEC 7816-3:2006 §12.2.1.
    pub const CLA_NOT_SUPPORTED: StatusWord = StatusWord(0x6E00);
    /// `6F 00`: no precise diagnosis. ISO/IEC 7816-4:2005 §5.1.3, Table 5.
    pub const NO_PRECISE_DIAGNOSIS: StatusWord = StatusWord(0x6F00);
}

/// The configured value of an object was longer than [`MAX_OBJECT_VALUE_LEN`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectTooLong {
    /// The length given.
    pub len: usize,
    /// The longest accepted, [`MAX_OBJECT_VALUE_LEN`].
    pub max: usize,
}

/// The security status of the application on one logical channel. SP 800-73-5 Part 2 §2.4.2;
/// ISO/IEC 7816-4:2005 §5.1.1.2 ("Each logical channel has its own security status").
#[derive(Clone, Copy)]
pub(crate) struct Security {
    /// The application security status indicator of key reference `80`.
    pub(crate) pin_verified: bool,
    /// The application security status indicator of the administration key `9B`, set only by the protocols of
    /// SP 800-73-5 Part 2 Appendix A.1 and A.2.
    pub(crate) admin_authenticated: bool,
}

/// What one logical channel keeps.
///
/// ISO/IEC 7816-4:2005 §5.1.1.2, §7.1.1 (the selected DF is current in the logical channel).
#[derive(Clone, Copy)]
pub(crate) struct Context {
    pub(crate) selected: bool,
    pub(crate) security: Security,
}

impl Context {
    /// Nothing selected, nothing authenticated.
    pub(crate) const NEW: Self = Self {
        selected: false,
        security: Security {
            pin_verified: false,
            admin_authenticated: false,
        },
    };
}

/// What a command can change. It is `Copy` so that [`PivApplet::process`] can put it back when the response
/// could not be written.
///
/// SP 800-73-5 Part 2 §2.4.2 (security status) and §2.5 (the state of the application).
#[derive(Clone, Copy)]
pub(crate) struct State<'a> {
    pub(crate) channels: CardChannels<Context, LOGICAL_CHANNELS>,
    /// The channel of the command being run.
    pub(crate) channel: u8,
    /// The channel on which the last command was a successful VERIFY (a link of a chain on it keeps
    /// this): what a "PIN Always" key asks.
    pub(crate) fresh: Option<u8>,
    pub(crate) retries_left: u8,
    /// The retry counter of the PUK.
    pub(crate) puk_retries_left: u8,
    /// The response data not yet fetched and the channel of the command that left it.
    pub(crate) pending: Option<(u8, Pending<'a>)>,
    pub(crate) chain: Option<Chain>,
    /// The administrator authentication begun and not yet answered.
    pub(crate) exchange: Option<Exchange>,
}

impl State<'_> {
    /// What the channel of the command keeps; nothing, if the channel is not open.
    pub(crate) fn context(&self) -> Context {
        self.channels
            .get(self.channel)
            .copied()
            .unwrap_or(Context::NEW)
    }

    /// Changes the security status of the channel of the command, if it is open.
    pub(crate) fn security_mut(&mut self) -> Option<&mut Security> {
        let context = self.channels.get_mut(self.channel)?;
        Some(&mut context.security)
    }
}

/// The PIV Card Application as a pure state machine.
///
/// The applet owns no I/O: [`PivApplet::process`] takes one command APDU and writes one response APDU. Its
/// state is, for each open logical channel, whether the application is selected there and the security status;
/// and for the whole card the retry counters of the PIN and the PUK, one unfinished chain and the response data GET RESPONSE has
/// yet to fetch. The objects it serves are borrowed from the caller: a
/// CHUID value ([`PivApplet::with_chuid`]), other values ([`PivApplet::with_objects`]) and a list of objects
/// that exist but are empty ([`PivApplet::with_empty_objects`]).
///
/// The private keys and the administration key are behind `B`, a [`KeyBackend`]; an applet given none has
/// [`NoKeys`]. What PUT DATA writes is kept by `S`, an [`ObjectStore`]; an applet given none has [`NoStore`].
///
/// The reference data and the retry counters live in this value only, and CHANGE REFERENCE DATA and RESET RETRY
/// COUNTER change them: an applet built again holds what it is given and starts with full counters, unless the
/// caller kept [`PivApplet::pin_reference_data`], [`PivApplet::puk_reference_data`] and both counts and gives
/// them back with [`PivApplet::with_pin_retries_left`] and [`PivApplet::with_puk_retries_left`]. It is
/// deliberately not `Copy`, so that a snapshot of a counter is not taken by accident. The reference data is not
/// overwritten when the value is dropped.
///
/// SP 800-73-5 Part 2 §2.4 (security architecture), §3 (the command interface), §3.1.1 (SELECT), §3.1.2
/// (GET DATA), §3.2.1 (VERIFY), §3.2.2 (CHANGE REFERENCE DATA), §3.2.3 (RESET RETRY COUNTER), §3.2.4 (GENERAL
/// AUTHENTICATE), §3.3.2 (GENERATE ASYMMETRIC KEY PAIR).
#[derive(Clone)]
pub struct PivApplet<'a, B = NoKeys, S = NoStore> {
    pub(crate) state: State<'a>,
    pub(crate) pin: Option<Pin>,
    pub(crate) puk: Option<Puk>,
    chuid: Option<&'a [u8]>,
    objects: &'a [(DataObject, &'a [u8])],
    empty: &'a [DataObject],
    /// Whether the card has the Discovery Object.
    discovery: bool,
    /// The version GET VERSION answers, if [`PivApplet::with_yubikey_compatibility`] was asked for.
    pub(crate) yubikey: Option<[u8; 3]>,
    pub(crate) backend: B,
    pub(crate) store: S,
    /// Whether the store's buffer may hold command data.
    pub(crate) staged: bool,
    /// The data of an unfinished chain.
    pub(crate) chain_data: [u8; MAX_CHAINED_DATA_LEN],
    /// A response computed on the card that GET RESPONSE has yet to fetch.
    pub(crate) computed: [u8; MAX_COMPUTED_LEN],
}

/// Shows the state, not the PIN reference data, any object value, any key operation's data nor the backend.
impl<B: KeyBackend, S: ObjectStore> fmt::Debug for PivApplet<'_, B, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PivApplet")
            .field("selected", &self.is_selected())
            .field("pin_verified", &self.is_pin_verified())
            .field("admin_authenticated", &self.is_admin_authenticated())
            .field(
                "open_channels",
                &(0..=MAX_CHANNEL)
                    .filter(|&n| self.is_channel_open(n))
                    .fold(0u32, |set, n| set | (1 << n)),
            )
            .field("pin_retries_left", &self.pin_retries_left())
            .field("puk_retries_left", &self.puk_retries_left())
            .finish_non_exhaustive()
    }
}

impl Default for PivApplet<'_, NoKeys> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> PivApplet<'a, NoKeys> {
    /// An applet that is not selected, holds no object and has no PIN.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: State {
                channels: CardChannels::new(Context::NEW),
                channel: 0,
                fresh: None,
                retries_left: 0,
                puk_retries_left: 0,
                pending: None,
                chain: None,
                exchange: None,
            },
            pin: None,
            puk: None,
            chuid: None,
            objects: &[],
            empty: &[],
            discovery: false,
            yubikey: None,
            backend: NoKeys,
            store: NoStore,
            staged: false,
            chain_data: [0; MAX_CHAINED_DATA_LEN],
            computed: [0; MAX_COMPUTED_LEN],
        }
    }

    /// Gives the applet its keys. Call it after the other `with_` methods.
    #[must_use]
    pub fn with_backend<B: KeyBackend>(self, backend: B) -> PivApplet<'a, B> {
        PivApplet {
            state: self.state,
            pin: self.pin,
            puk: self.puk,
            chuid: self.chuid,
            objects: self.objects,
            empty: self.empty,
            discovery: self.discovery,
            yubikey: self.yubikey,
            backend,
            store: self.store,
            staged: self.staged,
            chain_data: self.chain_data,
            computed: self.computed,
        }
    }

    /// Sets the PIV Card Application PIN (key reference `80`) and its retry value, which is both the initial
    /// value of the retry counter and the value a successful VERIFY restores. `pin` is the unpadded PIN, 6 to 8
    /// decimal digits.
    ///
    /// SP 800-73-5 Part 2 §2.4.3 (the format) and §3.2.1.1 (the retry value, 10 or less). The standard names
    /// an initial value and a reset value separately; this applet uses one number for both.
    ///
    /// # Errors
    ///
    /// [`PinConfigError`] if the PIN or the retry value is outside those limits.
    pub const fn with_pin(mut self, pin: &[u8], retries: u8) -> Result<Self, PinConfigError> {
        match Pin::new(pin, retries) {
            Ok(pin) => {
                self.state.retries_left = pin.retries;
                self.state.channels = CardChannels::new(Context::NEW);
                self.state.fresh = None;
                // As `reset`: nothing obtained under the old PIN is left to fetch or continue.
                self.state.pending = None;
                self.state.chain = None;
                self.state.exchange = None;
                self.computed = [0; MAX_COMPUTED_LEN];
                self.chain_data = [0; MAX_CHAINED_DATA_LEN];
                self.pin = Some(pin);
                Ok(self)
            }
            Err(e) => Err(e),
        }
    }

    /// As [`PivApplet::with_pin`], with the retry counter at `left` and not full: for a caller that kept the
    /// counter while there was no applet value, for instance on disk. A successful VERIFY restores `retries`,
    /// the retry value. `left` of 0 is a blocked PIN.
    ///
    /// The applet cannot tell how old `left` is: the caller has to keep the newest count, and has to have kept
    /// a count before it gives out the response that changed it.
    ///
    /// SP 800-73-5 Part 2 §3.2.1 (the retry counter, and that a counter at zero blocks the key reference) and
    /// §3.2.1.1 (the retry value).
    ///
    /// # Errors
    ///
    /// [`PinConfigError`] as [`PivApplet::with_pin`], and [`PinConfigError::RetriesLeft`] if `left` is above
    /// `retries`.
    pub const fn with_pin_retries_left(
        self,
        pin: &[u8],
        retries: u8,
        left: u8,
    ) -> Result<Self, PinConfigError> {
        match self.with_pin(pin, retries) {
            Ok(mut applet) => {
                if left > retries {
                    return Err(PinConfigError::RetriesLeft(left));
                }
                applet.state.retries_left = left;
                Ok(applet)
            }
            Err(e) => Err(e),
        }
    }

    /// Sets the PIN Unblocking Key (key reference `81`) and its retry value, which is both the initial value of
    /// its retry counter and the value a success restores. Without a PUK, RESET RETRY COUNTER is `6A 81` and
    /// CHANGE REFERENCE DATA of `81` is `6A 88`. It ends nothing that is under way: no security status of this
    /// card rests on the PUK.
    ///
    /// SP 800-73-5 Part 2 §2.4.3 (8 bytes of any value), §3.2.2, §3.2.3.
    ///
    /// # Errors
    ///
    /// [`PukConfigError::Retries`] if the retry value is 0 or above [`crate::MAX_PUK_RETRIES`].
    pub const fn with_puk(
        mut self,
        puk: &[u8; PUK_LEN],
        retries: u8,
    ) -> Result<Self, PukConfigError> {
        match Puk::new(puk, retries) {
            Ok(puk) => {
                self.state.puk_retries_left = puk.retries;
                self.puk = Some(puk);
                Ok(self)
            }
            Err(e) => Err(e),
        }
    }

    /// As [`PivApplet::with_puk`], with the retry counter at `left`: for a caller that kept the counter, as
    /// [`PivApplet::with_pin_retries_left`]. `left` of 0 is a blocked PUK.
    ///
    /// SP 800-73-5 Part 2 §3.2.3 (a PUK retry counter at zero blocks the reset).
    ///
    /// # Errors
    ///
    /// [`PukConfigError`] as [`PivApplet::with_puk`], and [`PukConfigError::RetriesLeft`] if `left` is above
    /// `retries`.
    pub const fn with_puk_retries_left(
        self,
        puk: &[u8; PUK_LEN],
        retries: u8,
        left: u8,
    ) -> Result<Self, PukConfigError> {
        match self.with_puk(puk, retries) {
            Ok(mut applet) => {
                if left > retries {
                    return Err(PukConfigError::RetriesLeft(left));
                }
                applet.state.puk_retries_left = left;
                Ok(applet)
            }
            Err(e) => Err(e),
        }
    }

    /// Takes what Yubico's PIV clients send beyond SP 800-73-5. Off unless this is called; it changes five
    /// things and no security rule:
    ///
    /// * SELECT also accepts the 5-byte AID [`piv_model::PIV_RID`], `A0 00 00 03 08`.
    /// * GET VERSION, `00 FD 00 00`, answers `version` (major, minor, patch) once PIV is selected.
    /// * GENERATE ASYMMETRIC KEY PAIR accepts a PIN policy (`AA`) and a touch policy (`AB`) that say what
    ///   this applet enforces for the key anyway: PIN never (`01`) for `9E`, once (`02`) for `9A` and `9D`,
    ///   always (`03`) for `9C`, and touch never (`01`). Any other value stays `6A 80`.
    /// * GET RESPONSE without Le, `00 C0 00 00`, takes up to 256 bytes instead of being `67 00`.
    /// * SELECT and GET DATA without Le are answered with their data. Without this they are answered `90 00`
    ///   with no data field (ISO/IEC 7816-4:2005 §5.1).
    ///
    /// The version is the caller's claim: a client decides from it which other commands to send, and this
    /// applet has none of them. Give a version below 5.3.0. From 5.3.0 clients send GET METADATA: some then
    /// fail to connect or to authenticate the administrator, and `OpenSC` sends it between VERIFY and a `9C`
    /// signature, which is then `69 82`. These clients, at a lower version, also take the `9B` key to be
    /// 3-key Triple DES (`03`).
    ///
    /// Not from SP 800-73-5: Yubico's APDU pages for the version
    /// (<https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/version.html>) and for generating a key
    /// pair (`generate-pair.html` beside it), and "PIV extensions"
    /// (<https://developers.yubico.com/PIV/Introduction/Yubico_extensions.html>).
    #[must_use]
    pub const fn with_yubikey_compatibility(mut self, version: [u8; 3]) -> Self {
        self.yubikey = Some(version);
        self
    }

    /// Gives data objects their values; GET DATA returns each as `53 L value`, subject to the object's read
    /// rule. An object also given to [`PivApplet::with_chuid`] takes that value. Objects that are not wrapped
    /// in tag `53` are ignored: the Discovery Object is [`PivApplet::with_discovery`]'s, and the BIT Group
    /// Template is not served.
    ///
    /// SP 800-73-5 Part 1 §3.5, Table 2 (the read rules) and Part 2 §3.1.2.
    ///
    /// # Errors
    ///
    /// [`ObjectTooLong`] if a value is longer than [`MAX_OBJECT_VALUE_LEN`].
    pub const fn with_objects(
        mut self,
        objects: &'a [(DataObject, &'a [u8])],
    ) -> Result<Self, ObjectTooLong> {
        let mut i = 0;
        while i < objects.len() {
            let len = objects[i].1.len();
            if len > MAX_OBJECT_VALUE_LEN {
                return Err(ObjectTooLong {
                    len,
                    max: MAX_OBJECT_VALUE_LEN,
                });
            }
            i += 1;
        }
        self.objects = objects;
        Ok(self)
    }

    /// Gives the CHUID object (`5FC102`) the value `value`; GET DATA returns it as `53 L value`.
    ///
    /// SP 800-73-5 Part 1 §4.2, Table 3 (the tag) and Part 2 §3.1.2 (tag `53` around the value). The
    /// content of a real CHUID (FASC-N, GUID, expiry, signature) is Part 1 §3.1.2 and is not checked here.
    ///
    /// # Errors
    ///
    /// [`ObjectTooLong`] if `value` is longer than [`MAX_OBJECT_VALUE_LEN`].
    pub const fn with_chuid(mut self, value: &'a [u8]) -> Result<Self, ObjectTooLong> {
        if value.len() > MAX_OBJECT_VALUE_LEN {
            return Err(ObjectTooLong {
                len: value.len(),
                max: MAX_OBJECT_VALUE_LEN,
            });
        }
        self.chuid = Some(value);
        Ok(self)
    }

    /// Declares the objects that exist with no value: GET DATA returns `53 00` for each.
    ///
    /// SP 800-73-5 Part 1 §4.1.1 ("created but not used SHALL be set to zero-length value") and Part 2
    /// §3.1.2. Objects that are not wrapped in tag `53` are ignored. The Discovery Object has no empty form
    /// ([`PivApplet::with_discovery`] gives it). A BIT Group Template of a card without OCC "SHALL contain
    /// no BITs" (Part 1 §3.3.6), but no encoding of that is given, so it is not served.
    #[must_use]
    pub const fn with_empty_objects(mut self, objects: &'a [DataObject]) -> Self {
        self.empty = objects;
        self
    }

    /// Gives the card the Discovery Object: GET DATA of `7E` returns [`DISCOVERY_OBJECT`], without VERIFY. It
    /// is served only while the applet also has a PIN (in either order of the two calls), since it states that
    /// the PIV Card Application PIN satisfies the access control rules.
    ///
    /// It is not served by default. The object is optional for this card: only one that implements the VCI, or
    /// lets the Global PIN or OCC satisfy the rules, must have it, and this applet does none of these. Whether
    /// the card has it is the issuer's choice, like every other object here, and its Security Object covers
    /// the object if it is there. The bytes are the applet's and not the caller's, so the policy cannot state
    /// what the applet does not do.
    ///
    /// SP 800-73-5 Part 1 §3.3.2, §3.5 Table 2 (read rule "Always"); Part 2 §3.1.2.
    #[must_use]
    pub const fn with_discovery(mut self) -> Self {
        self.discovery = true;
        self
    }
}

impl<'a, B: KeyBackend> PivApplet<'a, B, NoStore> {
    /// Gives the applet the store of the objects PUT DATA may replace. Call it last, after the other `with_`
    /// methods.
    #[must_use]
    pub fn with_store<S: ObjectStore>(self, store: S) -> PivApplet<'a, B, S> {
        PivApplet {
            state: self.state,
            pin: self.pin,
            puk: self.puk,
            chuid: self.chuid,
            objects: self.objects,
            empty: self.empty,
            discovery: self.discovery,
            yubikey: self.yubikey,
            backend: self.backend,
            store,
            staged: self.staged,
            chain_data: self.chain_data,
            computed: self.computed,
        }
    }
}

impl<'a, B: KeyBackend, S: ObjectStore> PivApplet<'a, B, S> {
    /// The store of the objects PUT DATA replaces.
    #[must_use]
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// The security status of the administration key `9B` on the basic channel: whether the administrator
    /// has authenticated.
    ///
    /// SP 800-73-5 Part 2 §2.4.2.
    #[must_use]
    pub const fn is_admin_authenticated(&self) -> bool {
        self.is_admin_authenticated_on(0)
    }

    /// The security status of `9B` on `channel`; `false` if the channel is not open.
    ///
    /// ISO/IEC 7816-4:2005 §5.1.1.2 (each logical channel has its own security status).
    #[must_use]
    pub const fn is_admin_authenticated_on(&self, channel: u8) -> bool {
        matches!(self.state.channels.get(channel), Some(c) if c.security.admin_authenticated)
    }

    /// The backend that holds the keys.
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Whether the PIV Card Application is the currently selected application on the basic channel.
    #[must_use]
    pub const fn is_selected(&self) -> bool {
        self.is_selected_on(0)
    }

    /// Whether logical channel `channel` is open. The basic channel, 0, always is.
    ///
    /// ISO/IEC 7816-4:2005 §5.1.1.2.
    #[must_use]
    pub const fn is_channel_open(&self, channel: u8) -> bool {
        self.state.channels.is_open(channel)
    }

    /// Whether the PIV Card Application is selected on `channel`; `false` if the channel is not open.
    #[must_use]
    pub const fn is_selected_on(&self, channel: u8) -> bool {
        matches!(self.state.channels.get(channel), Some(c) if c.selected)
    }

    /// The security status of the PIV Card Application PIN on the basic channel: whether it has been
    /// verified.
    ///
    /// SP 800-73-5 Part 2 §2.4.2.
    #[must_use]
    pub const fn is_pin_verified(&self) -> bool {
        self.is_pin_verified_on(0)
    }

    /// The security status of the PIN on `channel`; `false` if the channel is not open.
    ///
    /// ISO/IEC 7816-4:2005 §5.1.1.2 (each logical channel has its own security status).
    #[must_use]
    pub const fn is_pin_verified_on(&self, channel: u8) -> bool {
        matches!(self.state.channels.get(channel), Some(c) if c.security.pin_verified)
    }

    /// The retry counter of the PIN, or `None` if the applet has no PIN. `Some(0)` means blocked.
    ///
    /// SP 800-73-5 Part 2 §3.2.1.
    #[must_use]
    pub const fn pin_retries_left(&self) -> Option<u8> {
        match self.pin {
            Some(_) => Some(self.state.retries_left),
            None => None,
        }
    }

    /// The PIN as it now is, without its padding, or `None` if the applet has none: what CHANGE REFERENCE DATA
    /// or RESET RETRY COUNTER last made it, else what was configured. It is a secret, given out so that the
    /// caller can keep it and give it back with [`PivApplet::with_pin_retries_left`]; keep it, and the counts,
    /// before the response leaves.
    ///
    /// SP 800-73-5 Part 2 §2.4.3, §3.2.2, §3.2.3.
    #[must_use]
    pub fn pin_reference_data(&self) -> Option<&[u8]> {
        self.pin.as_ref().map(Pin::digits)
    }

    /// The PUK as it now is, or `None` if the applet has none. A secret, as
    /// [`PivApplet::pin_reference_data`].
    ///
    /// SP 800-73-5 Part 2 §2.4.3, §3.2.2.
    #[must_use]
    pub const fn puk_reference_data(&self) -> Option<&[u8; PUK_LEN]> {
        match &self.puk {
            Some(puk) => Some(puk.reference()),
            None => None,
        }
    }

    /// The retry counter of the PUK, or `None` if the applet has no PUK. `Some(0)` means blocked.
    ///
    /// SP 800-73-5 Part 2 §3.2.2, §3.2.3.
    #[must_use]
    pub const fn puk_retries_left(&self) -> Option<u8> {
        match self.puk {
            Some(_) => Some(self.state.puk_retries_left),
            None => None,
        }
    }

    /// Returns to the state after a card reset: only the basic channel open, nothing selected, the PIN not
    /// verified, the administrator not authenticated, no response pending, no chain or authentication begun. The reference data and both retry counters are kept.
    pub fn reset(&mut self) {
        self.state.channels.reset(Context::NEW);
        self.state.channel = 0;
        self.state.fresh = None;
        self.state.pending = None;
        self.state.chain = None;
        self.state.exchange = None;
        wipe(&mut self.computed);
        wipe(&mut self.chain_data);
        self.wipe_staged();
    }

    /// Answers one command APDU. The response APDU, data then `SW1 SW2`, is written to the start of `out`
    /// and its length returned. A refusal is a response with a status word, not an error.
    ///
    /// `out` of [`MAX_RESPONSE_LEN`] bytes is always enough. Any command but GET RESPONSE discards the
    /// response data still pending, and any command but the next link of a chain discards the chain. A key
    /// operation is refused with [`Error::BufferTooSmall`] before the backend is called unless `out` holds Le
    /// (at most 256) bytes and the status word.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `out` cannot hold the response; nothing is written and the state is
    /// unchanged.
    pub fn process(&mut self, command: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let before = self.state;
        let result = self.dispatch(command, out);
        if result.is_err() {
            self.state = before;
        } else {
            // What is no longer awaited is not kept.
            if !self.state.pending.is_some_and(|(_, p)| p.is_computed()) {
                wipe(&mut self.computed);
            }
            // A chain of another channel may have taken the place of one, so ask what the chain is.
            if self.state.chain.is_none_or(|c| c.is_put_data()) {
                wipe(&mut self.chain_data);
            }
            if self.state.chain.is_none_or(|c| !c.is_put_data()) {
                self.wipe_staged();
            }
        }
        result
    }

    fn wipe_staged(&mut self) {
        if core::mem::take(&mut self.staged) {
            wipe(self.store.staging());
        }
    }

    fn dispatch(&mut self, command: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        // Both are taken here: a path that does not put them back has ended the chain (SP 800-73-5 Part 2
        // §3.2.4) and come between VERIFY and a "PIN Always" operation.
        let chain = self.state.chain.take();
        let fresh = self.state.fresh.take();
        // An administrator authentication is answered by the next command or not at all.
        let exchange = self.state.exchange.take();
        let Ok((cmd, _form)) = Command::parse(command) else {
            self.state.pending = None;
            return refuse(word::WRONG_LENGTH, out);
        };
        // A class byte with no channel number is refused below, whatever the channel.
        let channel = Class::decode(cmd.cla).channel().unwrap_or(0);
        self.state.channel = channel;
        // A command on another channel is not part of the chain (ISO/IEC 7816-4:2005 §5.1.1.1: the other
        // bits of CLA are constant), and a VERIFY speaks for its own channel only.
        let chain = chain.filter(|c| c.channel() == channel);
        let pin_fresh = fresh == Some(channel);
        // GET RESPONSE is not one of the eight PIV commands (Part 2 §3, Table 2).
        let is_get_response = cmd.ins == GET_RESPONSE_INS;
        if !is_get_response {
            // ISO/IEC 7816-4:2005 §5.1.3: GET RESPONSE is issued "before issuing any other command".
            self.state.pending = None;
        }
        if is_get_response {
            // It only reads out what the last command left, so an authentication begun on any channel
            // stays.
            self.state.exchange = exchange;
            if indicates_secure_messaging(cmd.cla) {
                return refuse(StatusWord(PivStatus::SM_NOT_SUPPORTED.0), out);
            }
            if on_basic_channel(cmd.cla) != header::CLA_PLAIN {
                return refuse(word::CLA_NOT_SUPPORTED, out);
            }
            if let Err(status) = self.state.channels.check(channel, false) {
                return refuse(status, out);
            }
            return self.get_response(&cmd, out);
        }
        let exchange = exchange.filter(|e| e.channel() == channel);
        if cmd.ins == MANAGE_CHANNEL_INS {
            if indicates_secure_messaging(cmd.cla) {
                return refuse(StatusWord(PivStatus::SM_NOT_SUPPORTED.0), out);
            }
            return self.manage_channel(&cmd, out);
        }
        match self.yubikey {
            Some(version) if cmd.ins == GET_VERSION_INS => {
                return self.get_version(&cmd, version, out);
            }
            _ => {}
        }
        let Some(known) = piv_command(cmd.ins) else {
            return refuse(word::INS_NOT_SUPPORTED, out);
        };
        // A run with `9B` is under way from its first link: one that is refused, for its class byte too, or
        // dropped, too long or out of step is aborted, and leaves the status FALSE (SP 800-73-5 Part 2 §2.4.2).
        if known == piv_model::Command::GeneralAuthenticate && cmd.p2 == KeyRef::ADMIN.value() {
            self.set_admin_authenticated(false);
        }
        if indicates_secure_messaging(cmd.cla) {
            // Part 2 §4.2.7: "'68 82' - Secure messaging not supported".
            return refuse(StatusWord(PivStatus::SM_NOT_SUPPORTED.0), out);
        }
        // Only SELECT may name a channel that is not open: completing it opens the channel.
        if Class::decode(cmd.cla).channel().is_some() {
            let selects = known == piv_model::Command::Select;
            if let Err(status) = self.state.channels.check(channel, selects) {
                return refuse(status, out);
            }
        }
        if !known.cla_values().contains(&on_basic_channel(cmd.cla)) {
            return refuse(word::CLA_NOT_SUPPORTED, out);
        }
        match known {
            piv_model::Command::Select => self.select(&cmd, out),
            piv_model::Command::GetData => self.get_data(&cmd, out),
            piv_model::Command::Verify => self.verify(&cmd, out),
            piv_model::Command::ChangeReferenceData => self.change_reference_data(&cmd, out),
            piv_model::Command::ResetRetryCounter => self.reset_retry_counter(&cmd, out),
            piv_model::Command::GeneralAuthenticate
            | piv_model::Command::GenerateKeyPair
            | piv_model::Command::PutData => {
                self.chained(&cmd, known, chain, pin_fresh, exchange, out)
            }
            // Key establishment is not an instruction byte of its own: `piv_command` never gives it.
            _ => refuse(StatusWord(PivStatus::FUNCTION_NOT_SUPPORTED.0), out),
        }
    }

    /// MANAGE CHANNEL, ISO/IEC 7816-4:2005 §7.1.2. It is a function of the card, not of the PIV application,
    /// and SP 800-73-5 says nothing of it: it is served whether or not PIV is selected.
    ///
    /// A new channel starts with no security status. Opened from the basic channel it has nothing selected,
    /// as after a reset; opened from another, it has what that channel has selected (§7.1.2: the current DF
    /// becomes current on the new channel).
    fn manage_channel(&mut self, cmd: &Command<'_>, out: &mut [u8]) -> Result<usize, Error> {
        let answered = self.state.channels.manage(cmd, |from| Context {
            selected: from.is_some_and(|c| c.selected),
            ..Context::NEW
        });
        match answered {
            Ok(answer) => {
                let assigned = answer.assigned.map(|n| [n]);
                let data = assigned.as_ref().map_or(&[][..], |n| n.as_slice());
                Response::encode_into(data, answer.status, out)
            }
            Err(status) => refuse(status, out),
        }
    }

    /// SELECT, SP 800-73-5 Part 2 §3.1.1.
    fn select(&mut self, cmd: &Command<'_>, out: &mut [u8]) -> Result<usize, Error> {
        let aid_matches = cmd.p1 == 0x04
            && cmd.p2 == 0x00
            && (cmd.data == PIV_AID.as_slice()
                || cmd.data == PIV_AID_TRUNCATED.as_slice()
                || (self.yubikey.is_some() && cmd.data == PIV_RID.as_slice()));
        if !aid_matches {
            // Part 2 §3.1.1: an AID that is not the PIV application leaves the selection and every
            // security status indicator unchanged when PIV is selected; the only other word of the
            // table is `6A 82`, "application not found". A wrong P1 or P2 is answered the same way:
            // the table lists no word for it.
            return refuse(StatusWord(PivStatus::NOT_FOUND.0), out);
        }
        let apt = application_property_template();
        let data = if self.wants_no_data(cmd) {
            &[][..]
        } else {
            &apt[..]
        };
        let len = answer(data, cmd.le, out)?;
        // The selection takes effect only when the card completes the command: a `6C xx` answer
        // means "not processed" and a buffer that is too small is an error.
        if out[..len].ends_with(&StatusWord::SUCCESS.to_bytes()) {
            // ISO/IEC 7816-4:2005 §7.1.1: a completed SELECT opens the channel, if not yet opened.
            let channel = self.state.channel;
            if let Some(context) = self.state.channels.open_by_select(channel, Context::NEW) {
                context.selected = true;
            }
        }
        Ok(len)
    }

    /// Whether SELECT or GET DATA has to answer with no data field: the command has no Le, so Ne is zero. An
    /// applet with [`PivApplet::with_yubikey_compatibility`] sends the data all the same.
    ///
    /// ISO/IEC 7816-4:2005 §5.1 (Nr is at most Ne; no Le, no response data field), §7.1.1 (SELECT).
    const fn wants_no_data(&self, cmd: &Command<'_>) -> bool {
        cmd.le.is_none() && self.yubikey.is_none()
    }

    /// GET VERSION of [`PivApplet::with_yubikey_compatibility`]. Not a command of SP 800-73-5: an applet that
    /// is not selected does not know it.
    fn get_version(
        &mut self,
        cmd: &Command<'_>,
        version: [u8; 3],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if indicates_secure_messaging(cmd.cla) {
            return refuse(StatusWord(PivStatus::SM_NOT_SUPPORTED.0), out);
        }
        if on_basic_channel(cmd.cla) != header::CLA_PLAIN {
            return refuse(word::CLA_NOT_SUPPORTED, out);
        }
        if let Err(status) = self.state.channels.check(self.state.channel, false) {
            return refuse(status, out);
        }
        if !self.state.context().selected {
            return refuse(word::INS_NOT_SUPPORTED, out);
        }
        if (cmd.p1, cmd.p2) != (0x00, 0x00) {
            return refuse(StatusWord(PivStatus::INCORRECT_P1_P2.0), out);
        }
        answer(&version, cmd.le, out)
    }

    /// GET DATA, SP 800-73-5 Part 2 §3.1.2.
    fn get_data(&mut self, cmd: &Command<'_>, out: &mut [u8]) -> Result<usize, Error> {
        if !self.state.context().selected {
            // Part 2 defines no word for a command to an unselected application; `6A 82` is the
            // "not found" word of the SELECT and GET DATA tables.
            return refuse(StatusWord(PivStatus::NOT_FOUND.0), out);
        }
        if cmd.p1 != 0x3F || cmd.p2 != 0xFF {
            // Part 2 §3.1.2 syntax: P1 `3F`, P2 `FF`. The table lists no word for another value; Part 1
            // Table 7 gives `6A 86`.
            return refuse(StatusWord(PivStatus::INCORRECT_P1_P2.0), out);
        }
        let Some(tag) = tag_list_tag(cmd.data) else {
            // Part 2 §3.1.2 Table 6: the data field is the tag list `5C`. The table lists no word for
            // a malformed one; Part 1 Table 7 gives `6A 80`.
            return refuse(StatusWord(PivStatus::INCORRECT_COMMAND_DATA.0), out);
        };
        let object = DataObject::from_tag(tag);
        let Some(object) = object else {
            return refuse(StatusWord(PivStatus::NOT_FOUND.0), out);
        };
        // Its own TLV and the applet's own bytes: neither the configured values nor the store is asked.
        // SP 800-73-5 Part 2 §3.1.2; Part 1 §3.5 Table 2 (always readable).
        if object == DataObject::Discovery {
            if !self.discovery || self.pin.is_none() {
                return refuse(StatusWord(PivStatus::NOT_FOUND.0), out);
            }
            if self.wants_no_data(cmd) {
                return refuse(StatusWord::SUCCESS, out);
            }
            return answer(&DISCOVERY_OBJECT, cmd.le, out);
        }
        let stored = self.store.get(object).map(<[u8]>::len);
        let value = self.value_of(object);
        if stored.is_none() && value.is_none() {
            return refuse(StatusWord(PivStatus::NOT_FOUND.0), out);
        }
        if object.response_wrapper() != ResponseWrapper::Tag53 {
            return refuse(StatusWord(PivStatus::NOT_FOUND.0), out);
        }
        if !self.may_read(object.read_access().contact) {
            return refuse(StatusWord(PivStatus::SECURITY_STATUS_NOT_SATISFIED.0), out);
        }
        if self.wants_no_data(cmd) {
            return refuse(StatusWord::SUCCESS, out);
        }
        let (len, pending) = match (stored, value) {
            (Some(len), _) if len > MAX_OBJECT_VALUE_LEN => {
                return refuse(word::NO_PRECISE_DIAGNOSIS, out);
            }
            (Some(len), _) => (len, None),
            (None, value) => {
                let value = value.unwrap_or(&[]);
                (value.len(), Some(value))
            }
        };
        let mut header = [0; MAX_HEADER_LEN];
        let header_len = header_53(len, &mut header);
        let header = &header[..header_len];
        let pending = match pending {
            Some(value) => Pending::new(header, value),
            None => Pending::stored(header, object, len),
        };
        self.answer_object(pending, cmd.le, out)
    }

    fn value_of(&self, object: DataObject) -> Option<&'a [u8]> {
        if object == DataObject::Chuid && self.chuid.is_some() {
            return self.chuid;
        }
        if let Some((_, value)) = self.objects.iter().find(|(o, _)| *o == object) {
            return Some(value);
        }
        self.empty.contains(&object).then_some(&[])
    }

    /// Whether the security status satisfies a read rule of the contact interface. A rule this applet cannot
    /// satisfy (OCC alone, VCI, secure messaging, never) is not satisfied.
    ///
    /// SP 800-73-5 Part 1 §3.5, Table 2; Part 2 §2.4.1.
    fn may_read(&self, rule: Access) -> bool {
        match rule {
            Access::Always => true,
            Access::Pin | Access::PinOrOcc => self.state.context().security.pin_verified,
            _ => false,
        }
    }

    /// Answers with `53 L value`: whole if it fits 256 data bytes, else the first part and `61 xx`.
    fn answer_object(
        &mut self,
        mut pending: Pending<'a>,
        le: Option<u32>,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let total = pending.remaining();
        if total <= MAX_RESPONSE_DATA_LEN && le.is_some_and(|le| (le as usize) < total) {
            return refuse_le(total, out);
        }
        let ne = le.map_or(MAX_RESPONSE_DATA_LEN, |le| le as usize);
        let held = pending.object().and_then(|o| self.store.get(o));
        let len = pending.send(ne, held.unwrap_or(&[]), out)?;
        self.state.pending = (pending.remaining() > 0).then_some((self.state.channel, pending));
        Ok(len)
    }
}

/// The PIV command of an instruction byte, or `None` for any other.
fn piv_command(ins: u8) -> Option<piv_model::Command> {
    use piv_model::Command as C;
    [
        C::Select,
        C::GetData,
        C::Verify,
        C::ChangeReferenceData,
        C::ResetRetryCounter,
        C::GeneralAuthenticate,
        C::PutData,
        C::GenerateKeyPair,
    ]
    .into_iter()
    .find(|c| c.ins() == ins)
}

/// Whether an interindustry class byte indicates secure messaging of any kind: `04`, `08` and `0C` with their
/// chaining and channel variants, and bit 6 of the further interindustry class. A proprietary class byte
/// says nothing about it.
///
/// ISO/IEC 7816-4:2005 §5.1.1, Tables 2 and 3.
const fn indicates_secure_messaging(cla: u8) -> bool {
    match Class::decode(cla) {
        Class::FirstInterindustry {
            secure_messaging, ..
        }
        | Class::FurtherInterindustry {
            secure_messaging, ..
        } => !matches!(secure_messaging, SecureMessaging::None),
        _ => false,
    }
}

/// The tag in a data field that is exactly `5C L tag` with one to three tag bytes. `L` may be the short form
/// or a long form of BER-TLV.
///
/// SP 800-73-5 Part 2 §3.1.2, Table 6 and footnote 6 (Lc is `05` for a three-byte tag, `03` for `7E`, `04`
/// for `7F61`, which is the short form); ISO/IEC 7816-4:2005 §5.2.2.2, Table 8 (`81` to `84` announce one to
/// four length bytes; `80` and `85` to `FF` are invalid).
fn tag_list_tag(data: &[u8]) -> Option<&[u8]> {
    let [0x5C, rest @ ..] = data else {
        return None;
    };
    let (len, tag) = ber_length(rest)?;
    (len == tag.len() && (1..=3).contains(&tag.len())).then_some(tag)
}

/// A BER-TLV length field at the start of `data`, short form or long, and what follows it.
///
/// ISO/IEC 7816-4:2005 §5.2.2.2, Table 8.
pub(crate) fn ber_length(data: &[u8]) -> Option<(usize, &[u8])> {
    let (first, rest) = data.split_first()?;
    let (len, rest) = match *first {
        0x00..=0x7F => (u32::from(*first), rest),
        0x81..=0x84 => {
            let (bytes, rest) = rest.split_at_checked(usize::from(*first & 0x07))?;
            let len = bytes.iter().fold(0, |len, b| (len << 8) | u32::from(*b));
            (len, rest)
        }
        _ => return None,
    };
    Some((usize::try_from(len).ok()?, rest))
}

/// Writes the header of `53 L value` for a value of `len` bytes and returns the header's length: `53 L` below
/// 128, `53 81 L` to 255, `53 82 HH LL` above. `len` is at most [`MAX_OBJECT_VALUE_LEN`].
///
/// SP 800-73-5 Part 2 §3.1.2 (tag `53` containing the value); ITU-T X.690 (02/2021) §8.1.3.3 to §8.1.3.5.
fn header_53(len: usize, out: &mut [u8; MAX_HEADER_LEN]) -> usize {
    let [.., high, low] = len.to_be_bytes();
    let (header, n) = match len {
        0..=0x7F => ([0x53, low, 0, 0], 2),
        0x80..=0xFF => ([0x53, 0x81, low, 0], 3),
        _ => ([0x53, 0x82, high, low], 4),
    };
    *out = header;
    n
}

/// The application property template of SP 800-73-5 Part 2 §3.1.1, Table 3: tag `61` holding `4F` (the
/// complete AID) and `79` (the coexistent tag allocation authority template, Table 4, holding `4F`).
///
/// UNVERIFIED: the value of the inner `4F` of tag `79`. Table 4 says only "See Sec. 2.2, Part 1"; this
/// applet writes the RID (`A0 00 00 03 08`), which is the part of the AID that identifies the authority.
/// Tags `50`, `5F50` and `AC` are optional or conditional and are not returned.
fn application_property_template() -> [u8; APT_LEN] {
    let mut apt = [0u8; APT_LEN];
    apt[0] = 0x61;
    apt[1] = 22;
    apt[2] = 0x4F;
    apt[3] = 11;
    apt[4..15].copy_from_slice(&PIV_AID);
    apt[15] = 0x79;
    apt[16] = 7;
    apt[17] = 0x4F;
    apt[18] = 5;
    apt[19..24].copy_from_slice(&PIV_RID);
    apt
}

/// Writes a response with `data` and `9000`, unless the command's Le is smaller than the data: then the
/// card answers `6C xx` with the exact length and no data.
///
/// ISO/IEC 7816-3:2006 §12.2.1, Table 14 (`6C XY`: wrong Le, SW2 is the exact number of available bytes).
/// SP 800-73-5 Part 2 itself never uses `6C xx` and always gives Le `00`.
fn answer(data: &[u8], le: Option<u32>, out: &mut [u8]) -> Result<usize, Error> {
    if le.is_some_and(|le| (le as usize) < data.len()) {
        return refuse_le(data.len(), out);
    }
    Response::encode_into(data, StatusWord::SUCCESS, out)
}

/// `6C xx` for `available` bytes, 1 to 256; 256 is `00`.
fn refuse_le(available: usize, out: &mut [u8]) -> Result<usize, Error> {
    let [.., low] = available.to_be_bytes();
    refuse(StatusWord::new(0x6C, low), out)
}

/// Writes a response that is only a status word.
pub(crate) fn refuse(status: StatusWord, out: &mut [u8]) -> Result<usize, Error> {
    Response::encode_into(&[], status, out)
}
