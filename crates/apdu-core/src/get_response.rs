//! The GET RESPONSE command.

use crate::{Command, StatusClass, StatusWord};

/// INS of GET RESPONSE, `C0`.
///
/// SP 800-73-5 Part 2 uses the command but does not define it: footnote 5 of §3.1.2 and the
/// text of §3.2.4 point to Appendix A.4.1 Command 3 (`CLA '00'`, `INS 'C0'`, `P1 '00'`,
/// `P2 '00'`, `Le` = "length of remaining response as indicated by previous SW1-SW2"), and
/// Appendix A.3 shows `'00 C0 00 00 08'`; §4.2.6 shows `'00 C0 00 00 00'` and
/// `'00 C0 00 00 xx'`. The command itself is defined in ISO/IEC 7816-4:2005 §7.6.1 (Table 81: INS `C0`, P1-P2
/// `0000`, no Lc and no data, Le present for Ne > 0) and listed in §5.1.2 (Table 4).
pub const GET_RESPONSE_INS: u8 = 0xC0;

/// Builds `CLA C0 00 00 Le`, case 2 short or extended depending on `le`.
///
/// `cla` is configurable: SP 800-73-5 Part 2 uses `00`; CCID 1.1 §7.3 notes that "the CLA byte
/// for the Get Response command can be one of several values" (`bClassGetResponse`). `le` is the
/// number of bytes wanted, 1..=256 for the short wire form where 256 is `00`
/// (SP 800-73-5 Part 2 §4.2.6: `'00 C0 00 00 00'` requests the next 256 bytes).
///
/// Source: SP 800-73-5 Part 2 Appendix A.4.1 Command 3; the meaning of INS `C0` is ISO/IEC
/// ISO/IEC 7816-4:2005 §7.6.1 (Table 81).
#[must_use]
pub const fn get_response(cla: u8, le: u32) -> Command<'static> {
    Command::new(cla, GET_RESPONSE_INS, 0x00, 0x00).with_le(le)
}

/// Builds the GET RESPONSE that follows `sw` when it is `61xx`, with Le = SW2 (`61 00` gives 256).
///
/// Returns `None` for any other status word. `cla` should be the class byte of the command that
/// produced the `61xx`: ISO/IEC 7816-4:2005 §5.1.3 says a GET RESPONSE "may be issued with the
/// same CLA and using SW2 (number of data bytes still available) as short Le field", before any
/// other command; §7.6.1 says an all-zero Le asks for all the available bytes (256 for a short
/// Le), which is how `61 00` is read here.
///
/// Source: SP 800-73-5 Part 2 Appendix A.4.1 Command 3 (Le is "xx length of remaining response
/// as indicated by previous SW1-SW2"), Appendix A.3 (`61 08` is followed by `00 C0 00 00 08`),
/// Appendix A.6 Table 25 (`61 00` is followed by `00 C0 00 00 00`).
#[must_use]
pub fn get_response_for(cla: u8, sw: StatusWord) -> Option<Command<'static>> {
    match sw.class() {
        StatusClass::MoreData { available } => Some(get_response(
            cla,
            if available == 0 {
                256
            } else {
                u32::from(available)
            },
        )),
        _ => None,
    }
}

/// The command `command` re-issued after a `6Cxx` answer: the same bytes with Le set to SW2.
///
/// Returns `None` for any other status word. SW2 `00` gives 256, as for a short Le. The result is a
/// copy of `command` whose only change is `le`; it does not touch CLA, so a command that was
/// part of a chain keeps its chaining bit.
///
/// Source: ISO/IEC 7816-4:2005 §5.1.3 ("If SW1 is set to '6C', then the process is aborted and
/// before issuing any other command, the same command may be re-issued using SW2 (exact number of
/// available data bytes) as short Le field"; Table 5: `6CXX`, wrong Le field, SW2 encodes the
/// exact number of available data bytes). ISO/IEC 7816-3:2006 §12.2.1 adds that in T=0 the card
/// "should not" use `6C` for cases 1 and 3; the function does not check the case, so a case 3
/// command given here gains an Le the card did not expect.
#[must_use]
pub fn reissue_with_exact_le(command: Command<'_>, sw: StatusWord) -> Option<Command<'_>> {
    match sw.class() {
        StatusClass::WrongLength { exact_le } => Some(command.with_le(if exact_le == 0 {
            256
        } else {
            u32::from(exact_le)
        })),
        _ => None,
    }
}
