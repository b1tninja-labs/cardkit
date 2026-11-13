//! Command header bytes (CLA, INS, P1, P2, Lc, Le) of the PIV card commands.
//!
//! SP 800-73-5 Part 2 §3.1 to §3.3, "Command Syntax" of each command. These are constants only; no APDU
//! is built here.

/// CLA `00`: no chaining, no secure messaging.
///
/// SP 800-73-5 Part 2 §3.1.1 to §3.3.2 (command syntax, CLA).
pub const CLA_PLAIN: u8 = 0x00;
/// CLA `10`: command chaining.
///
/// SP 800-73-5 Part 2 §3.2.1, §3.2.4, §3.3.1, §3.3.2 (command syntax, CLA).
pub const CLA_CHAINING: u8 = 0x10;
/// CLA `0C`: secure messaging.
///
/// SP 800-73-5 Part 2 §3.1.2, §3.2.1, §3.2.2, §3.2.4 (command syntax, CLA).
pub const CLA_SM: u8 = 0x0C;
/// CLA `1C`: secure messaging with command chaining.
///
/// SP 800-73-5 Part 2 §3.2.1, §3.2.4 (command syntax, CLA).
pub const CLA_SM_CHAINING: u8 = 0x1C;

/// SELECT.
///
/// SP 800-73-5 Part 2 §3.1.1.
pub const INS_SELECT: u8 = 0xA4;
/// GET DATA.
///
/// SP 800-73-5 Part 2 §3.1.2.
pub const INS_GET_DATA: u8 = 0xCB;
/// VERIFY.
///
/// SP 800-73-5 Part 2 §3.2.1.
pub const INS_VERIFY: u8 = 0x20;
/// CHANGE REFERENCE DATA.
///
/// SP 800-73-5 Part 2 §3.2.2.
pub const INS_CHANGE_REFERENCE_DATA: u8 = 0x24;
/// RESET RETRY COUNTER.
///
/// SP 800-73-5 Part 2 §3.2.3.
pub const INS_RESET_RETRY_COUNTER: u8 = 0x2C;
/// GENERAL AUTHENTICATE.
///
/// SP 800-73-5 Part 2 §3.2.4.
pub const INS_GENERAL_AUTHENTICATE: u8 = 0x87;
/// PUT DATA.
///
/// SP 800-73-5 Part 2 §3.3.1.
pub const INS_PUT_DATA: u8 = 0xDB;
/// GENERATE ASYMMETRIC KEY PAIR.
///
/// SP 800-73-5 Part 2 §3.3.2.
pub const INS_GENERATE_KEY_PAIR: u8 = 0x47;
/// GET RESPONSE (ISO 7816-4), used after a `61 xx` status word. Part 2 does not define it in its body;
/// it appears in the examples (`CLA 00, INS C0, P1 00, P2 00, Le xx`).
///
/// SP 800-73-5 Part 2 Appendix A.4.1, Command 3.
pub const INS_GET_RESPONSE: u8 = 0xC0;

/// SELECT P1 `04`.
///
/// SP 800-73-5 Part 2 §3.1.1.
pub const SELECT_P1: u8 = 0x04;
/// SELECT P2 `00`.
///
/// SP 800-73-5 Part 2 §3.1.1.
pub const SELECT_P2: u8 = 0x00;
/// Le `00` of SELECT, GET DATA and GENERATE ASYMMETRIC KEY PAIR.
///
/// SP 800-73-5 Part 2 §3.1.1, §3.1.2, §3.3.2.
pub const LE_MAX: u8 = 0x00;

/// GET DATA and PUT DATA P1 `3F`.
///
/// SP 800-73-5 Part 2 §3.1.2, §3.3.1.
pub const DATA_P1: u8 = 0x3F;
/// GET DATA and PUT DATA P2 `FF`.
///
/// SP 800-73-5 Part 2 §3.1.2, §3.3.1.
pub const DATA_P2: u8 = 0xFF;

/// VERIFY P1 `00`: compare, or (with no data field) read back the retry count.
///
/// SP 800-73-5 Part 2 §3.2.1.
pub const VERIFY_P1_COMPARE: u8 = 0x00;
/// VERIFY P1 `FF`: reset the security status of the reference in P2. Any other P1 returns `6A 86`.
///
/// SP 800-73-5 Part 2 §3.2.1.
pub const VERIFY_P1_RESET: u8 = 0xFF;
/// VERIFY Lc `08` for the PIV Card Application PIN, the Global PIN and the pairing code.
///
/// SP 800-73-5 Part 2 §3.2.1 (command syntax, Lc).
pub const VERIFY_LC_PIN: u8 = 0x08;

/// CHANGE REFERENCE DATA and RESET RETRY COUNTER P1 `00`.
///
/// SP 800-73-5 Part 2 §3.2.2, §3.2.3.
pub const CHANGE_P1: u8 = 0x00;
/// CHANGE REFERENCE DATA and RESET RETRY COUNTER Lc `10`: two concatenated 8-byte values.
///
/// SP 800-73-5 Part 2 §3.2.2, §3.2.3.
pub const CHANGE_LC: u8 = 0x10;
/// RESET RETRY COUNTER P2 `80`, the only key reference allowed.
///
/// SP 800-73-5 Part 2 §3.2.3.
pub const RESET_RETRY_P2: u8 = 0x80;

/// GENERATE ASYMMETRIC KEY PAIR P1 `00`.
///
/// SP 800-73-5 Part 2 §3.3.2.
pub const GENERATE_P1: u8 = 0x00;
