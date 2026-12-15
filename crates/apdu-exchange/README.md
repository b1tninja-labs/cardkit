# apdu-exchange

The loop between an application and a card, over any transport: send one command (chaining it if its data does
not fit), follow `61xx` with GET RESPONSE, resend once after `6Cxx`, and return the complete response data and the
final status word. `#![no_std]`, no allocation (the caller supplies every buffer), `unsafe` forbidden by the
workspace lint table. Specified by the `apdu-exchange` row of `docs/design/layers.md`; the status of every
obligation is in `ROADMAP.md`.

It exists because `piv-card` transmits once and never sends GET RESPONSE (so any object over 256 bytes fails; PIV
certificates reach about 1,856 bytes) and has no command chaining. `exchange` makes a certificate read and a chained
GENERAL AUTHENTICATE work over any `Transmit`.

## Dependency

`apdu-core = { path = "../apdu-core" }`, and nothing else. Why: `exchange` is the procedure that drives
`apdu-core`'s `Command` (encode in the short or extended form), `Response` (split data and status), `StatusWord` and
`StatusClass` (recognise `61xx` and `6Cxx`), `Fragmenter` (the chain) and `get_response_for` (the GET RESPONSE
command). The `t1` module uses `apdu_core::t1` (block framing, the LRC, the parameters read from an Answer-to-Reset) and nothing else. It must not depend on pcsc, USB, CCID or PIV: a transport implements `Transmit` and lives in its own crate,
and PIV meaning belongs to `piv-card`. It does not depend on `piv-model`.

## Public API (names)

- Transport: `Transmit` (`type Error`, `capabilities`, `transmit`), `Capabilities` (`max_command`, `max_response`,
  `extended`, `reader_resolves`; `SHORT_APDU`, `EXTENDED_APDU`, `with_*`; `Default` is `SHORT_APDU`).
- Procedure: `exchange`, `Buffers` (`command`, `response`).
- Rules: `Policy` (`chaining`, `wrong_le`, `max_get_response`, `get_response_cla`, `chain_chunk_len`; `DEFAULT`, `with_*`), `Chaining`
  (`Never`, `WhenNeeded`), `WrongLe` (`Resend`, `Report`), `GetResponseCla` (`FollowCommand`, `Fixed`),
  `DEFAULT_MAX_GET_RESPONSE`, `DEFAULT_CHAIN_CHUNK_LEN`.
- T=1 engine, in the module `t1` (`apdu_exchange::t1`): `T1Engine` (`new`, `step`, `ifsc`, `ifsd`), `Event` (`Start`, `StartIfsRequest`,
  `StartResynch`, `Received`, `Corrupt`, `Timeout`), `Step` (`Send`, `Done`, `WarmReset`), `T1Error`, `MAX_CONSECUTIVE_FAILURES`,
  `MAX_RESYNCH_ATTEMPTS`. Sans-IO, interface-device side only, LRC only; it sits below `Transmit` and is not wired to it.
- `Error<E>`: `Transport`, `Apdu`, `CommandTooLarge`, `ChainingNotAllowed`, `OutputFull`, `GetResponseLimit`,
  `RepeatedWrongLe`, `TransportLength`.

```rust
use apdu_core::Command;
use apdu_exchange::{Buffers, Capabilities, Policy, Transmit, exchange};

struct Echo; // a card that answers every command `01 02 90 00`
impl Transmit for Echo {
    type Error = core::convert::Infallible;
    fn capabilities(&self) -> Capabilities { Capabilities::SHORT_APDU }
    fn transmit(&mut self, _c: &[u8], r: &mut [u8]) -> Result<usize, Self::Error> {
        r[..4].copy_from_slice(&[1, 2, 0x90, 0x00]);
        Ok(4)
    }
}
let (mut tx, mut rx, mut out) = ([0u8; 300], [0u8; 300], [0u8; 16]);
let cmd = Command::new(0x00, 0xCB, 0x3F, 0xFF).with_le(256);
let reply = exchange(&mut Echo, &cmd, &Policy::DEFAULT,
    Buffers { command: &mut tx, response: &mut rx }, &mut out).unwrap();
assert_eq!(reply.data, [1, 2]);
```

## Behaviour

1. **Form.** The command goes out as ONE APDU if it can: short if data is 0..=255 bytes, Le is at most 256 and the
   whole APDU is within `max_command`; else extended if `extended` is set and it fits. Otherwise the data is the
   problem and the command is CHAINED (`Policy::chaining` permitting): CLA chaining bit set on every command but
   the last, data in chunks of at most `Policy::chain_chunk_len` bytes (255 by default; more only on an extended
   transport; fewer when `max_command` leaves no room for Lc and Le), Le only on the last. A command that no form can carry because of its Le (above 256 on a short-only
   transport) is `Error::Apdu(LeOutOfRange)`, never clamped and never chained.
2. **Chain failure.** If a command of the chain other than the last does not answer `9000`, nothing more is sent
   and that status is returned (with that response's data, normally none). `61xx` on a non-final command is
   returned too, not followed.
3. **`61xx`.** GET RESPONSE with Le = SW2 (`00` meaning 256) is sent and its data appended, until the status is
   not `61xx`, at most `max_get_response` times (default 256, which carries 64 KiB in 256-byte pieces); one more
   is `Error::GetResponseLimit`.
4. **`6Cxx`.** On the final command, the same command is resent once with Le = SW2 (`00` meaning 256). A second
   `6Cxx` is `Error::RepeatedWrongLe`. `WrongLe::Report` turns the resend off.
5. **Reader resolves.** With `Capabilities::reader_resolves` set (a CCID at the APDU level) neither step 3 nor
   step 4 happens: whatever status the reader returns is returned.
6. **Bounds and errors.** The caller's output buffer full is `Error::OutputFull`; the transport's own error is
   `Error::Transport(e)` unchanged. Any card status other than `9000` that is not acted on above is returned in
   the `Response`, not as an error.

## Deviations from `docs/design/layers.md`

- **Who resolves `61xx` and `6Cxx`.** The notes say the exchange layer "must be level-aware or idempotent". It is
  both: `reader_resolves` says what the transport knows, and the host loop does nothing on a status that is not
  `61xx`/`6Cxx`, so a reader that already resolved it looks like `9000` and costs nothing. The default is
  host-resolves (`false`). A PC/SC transport cannot know the level (PC/SC does not expose it; `PC/SC (not in
  corpus)`, `[unread]`) and leaves it `false`.
- **GET RESPONSE class.** The notes do not say. SP 800-73-5 Part 2 shows `00 C0 ...` in every example, including
  Table 25 and §4.2.6, where the command it follows has CLA `0C` (secure messaging). The default
  (`GetResponseCla::FollowCommand`) sends the CLA of the command unchanged, which is the rule of ISO/IEC
  7816-4:2005 §5.1.3 and what CCID's `bClassGetResponse = FFh` does. It equals `00` for a plain command and for a
  finished chain (the last command of a chain has bit 5 clear), but sends `0C C0` after a `0C` command, which
  SP 800-73-5 Part 2 does not. Use `GetResponseCla::Fixed(0x00)` for secure messaging.
- **Chunks are short unless the caller asks.** By default a chain uses short commands of at most 255 data bytes even
  on an extended-capable transport. `Policy::with_chain_chunk_len(n)` with `n` above 255 makes the chunks extended,
  up to `n`, `max_command` less 9 and 65535, on a transport that declares `extended` only (a short-only transport
  is clamped to 255). Whether a card accepts extended commands inside a chain is ISO/IEC 7816-4 (`[unread]`) and is
  not checked: use it only for a card known to take them.
- **Data of an intermediate `9000` is discarded.** SP 800-73-5 Part 2 A.4.1 Response 1 shows none.
- **`6Cxx` is corrected only on the command, not on GET RESPONSE.** A `6Cxx` answering a GET RESPONSE is returned
  as the status. A `6Cxx` answering a command with no Le is returned too, not resent (there is no Le to correct).
- **Maximum sizes.** `Capabilities::max_command` and `max_response` bound the encoded command and the response; the
  transport's response buffer is passed to it capped at `max_response`.

## Idempotence: what can be repeated safely

- **A status check is free.** After every response the loop looks at the status; `9000` or any status other than
  `61xx` and `6Cxx` ends it with no further traffic. So the host loop is safe over a reader that already sent GET
  RESPONSE or resent a `6Cxx`: it sees the final status and does nothing.
- **GET RESPONSE is not repeated.** The card holds its pending output until the next command; this crate sends each
  GET RESPONSE once and never again. A GET RESPONSE whose response was lost cannot be re-fetched safely
  (ISO/IEC 7816-4:2005 §7.6.1 does not say). A failed exchange must be restarted from the command.
- **The command is not idempotent in general.** A chain re-executes on restart; SP 800-73-5 Part 2 §3.2.4 says an
  interrupted GENERAL AUTHENTICATE chain has no effect on the card. After `6Cxx` the command is sent a SECOND time,
  with a different Le. `6Cxx` means the card aborted the process, and ISO/IEC 7816-4:2005 §5.1.3 says non-volatile
  memory is unchanged for every SW1 `6X` except `63` and `65`, so the first attempt did not change it; ISO/IEC
  7816-3:2006 §12.2.1 (Table 14) also calls it "process aborted". The standards are silent on volatile state and on
  work a card may have done before aborting (a signature computed and discarded, a counter in RAM). For a command
  with such side effects set `WrongLe::Report` and handle `6Cxx` yourself.
- **Chaining is caller-controlled.** `Chaining::Never` guarantees a command is never split; one that needs it fails
  with `ChainingNotAllowed` before anything is sent.

## Sources

SP 800-73-5 Part 2 and CCID 1.1 were read, and ISO/IEC 7816-4:2005 and ISO/IEC 7816-3:2006 from a
local copy of the ISO text (7816-4 has later editions; which is current is not recorded). The PC/SC specification
was not available: the one rule that needs it is anchored `PC/SC (not in corpus)` and is `[unread]` in the roadmap.
Rows read against ISO that could not be promoted say why.

## Mutations

`ROADMAP.md` cites mutation ids. Each was applied once to `src/`, the edit confirmed by printing the changed line,
`cargo test -p apdu-exchange --no-fail-fast` run, a test seen to fail, and the file restored from a copy kept
outside the repository and checked with `diff`. `M21` was not used. `M38` to `M61` belong to `src/t1.rs` and are caught by `tests/t1_engine.rs`. `M30` is the break of the corrected GET RESPONSE class rule.

| Id | The break |
|---|---|
| M1 | send Le on every chained command |
| M2 | skip the append of GET RESPONSE data |
| M3 | SW2 `00` of `6Cxx` taken as Le 0 |
| M4 | resend after `6Cxx` without changing Le |
| M5 | drop the stop on an intermediate failure |
| M6 | a second `6Cxx` is not an error |
| M7 | ignore `reader_resolves` in the `61xx` loop |
| M8 | GET RESPONSE bound off by one |
| M9 | GET RESPONSE keeps the chaining bit in CLA (retired: the code it broke was replaced, see M30) |
| M10 | ignore `Chaining::Never` |
| M11 | output buffer: a piece that exactly fits is refused |
| M12 | never choose the extended form |
| M13 | resend `6Cxx` even when the command had no Le |
| M14 | ignore `reader_resolves` for `6Cxx` |
| M15 | ignore `WrongLe::Report` |
| M16 | ignore `GetResponseCla::Fixed` |
| M17 | replace the transport error by another error |
| M18 | drop the check on the byte count the transport reports |
| M19 | drop the "no room for a chunk" check |
| M20 | chunk size ignores `max_command` |
| M22 | try the extended form before the short one |
| M23 | a final status other than `9000` becomes an error |
| M24 | a response shorter than two bytes is accepted as `9000` |
| M25 | `DEFAULT_MAX_GET_RESPONSE` 254 |
| M26 | `Capabilities::SHORT_APDU` sets `reader_resolves` |
| M27 | a command of exactly `max_command` bytes does not fit |
| M28 | chunk of 254 instead of 255 |
| M29 | SW2 `00` of `61xx` taken as Le 0 |
| M30 | GET RESPONSE clears the chaining bit of the command CLA (the behaviour before the correction) |
| M31 | chain chunk length ignores `Policy::chain_chunk_len` (always 255) |
| M32 | a short-only transport is not clamped to 255 |
| M33 | extended chunk sized with the short overhead |
| M34 | no 65535 ceiling on an extended chunk |
| M35 | a chunk limit of 0 is not refused |
| M36 | no fallback to a short chunk when the extended room is 255 or less |
| M37 | `DEFAULT_CHAIN_CHUNK_LEN` 1000 |
| M38 | chunk length is 254 whatever IFSC is | `t1_engine::a_chain_uses_ifsc_from_the_atr`, `a_command_longer_than_ifsc_is_chained_with_r_blocks_between`, `the_card_s_ifs_request_changes_ifsc_and_the_next_chunk`, `a_wtx_during_a_chain_does_not_lose_the_chain` |
| M39 | the M-bit is never set (a long command is cut off) | `t1_engine::a_command_longer_than_ifsc_is_chained_with_r_blocks_between`, `a_chain_uses_ifsc_from_the_atr`, `a_wtx_during_a_chain_does_not_lose_the_chain` |
| M40 | our N(S) is not toggled on an R-block acknowledgment | `t1_engine::a_command_longer_than_ifsc_is_chained_with_r_blocks_between`, `a_chain_uses_ifsc_from_the_atr`, `the_card_s_ifs_request_changes_ifsc_and_the_next_chunk` |
| M41 | our N(S) is not toggled when the card's I-block acknowledges our last block | `t1_engine::send_sequence_numbers_alternate_over_exchanges_and_count_each_side_on_its_own`, `three_failures_in_a_row_make_s_resynch_request_and_the_response_resets_the_protocol` |
| M42 | the card's expected N(S) is not toggled on receipt | `t1_engine::a_chained_response_is_acknowledged_with_r_and_concatenated`, `send_sequence_numbers_alternate_over_exchanges_and_count_each_side_on_its_own`, `a_repeated_r_block_is_sent_again_when_it_is_not_answered` |
| M43 | R-block N(R) inverted | `t1_engine::a_chained_response_is_acknowledged_with_r_and_concatenated`, `a_bad_lrc_after_an_i_block_is_answered_with_r_n_r_and_the_edc_code`, `a_timeout_after_an_i_block_is_answered_with_r_and_the_other_error_code` |
| M44 | the S(WTX response) wait multiplier is always 1 | `t1_engine::a_wtx_request_is_answered_with_the_same_inf_and_a_longer_wait` |
| M45 | the card's S(IFS request) is answered but IFSC is not changed | `t1_engine::the_card_s_ifs_request_changes_ifsc_and_the_next_chunk`, `resynchronisation_restores_the_initial_ifsc_and_ifsd` |
| M46 | IFS `00` and `FF` from the card are taken | `t1_engine::a_reserved_ifs_value_from_the_card_is_not_taken` |
| M47 | `MAX_CONSECUTIVE_FAILURES` 4 | `t1_engine::three_failures_in_a_row_make_s_resynch_request_and_the_response_resets_the_protocol`, `three_failed_resynch_requests_end_in_a_warm_reset`, `failing_at_the_start_of_the_protocol_goes_straight_to_a_warm_reset` |
| M48 | a start-of-protocol failure resynchronises instead of resetting | `t1_engine::failing_at_the_start_of_the_protocol_goes_straight_to_a_warm_reset` |
| M49 | `MAX_RESYNCH_ATTEMPTS` 4 | `t1_engine::three_failed_resynch_requests_end_in_a_warm_reset` |
| M50 | S(RESYNCH response) does not reset our N(S) | `t1_engine::three_failures_in_a_row_make_s_resynch_request_and_the_response_resets_the_protocol` |
| M51 | S(RESYNCH response) does not restore IFSC | `t1_engine::resynchronisation_restores_the_initial_ifsc_and_ifsd` |
| M52 | an R(N(R) = N(S)) is taken as an acknowledgment | `t1_engine::r_n_r_equal_to_our_ns_makes_us_send_the_i_block_again` |
| M53 | the node-address check is removed | `t1_engine::a_block_from_another_logical_connection_is_not_taken` |
| M54a | the IFSD bound is removed on the card's first I-block | `t1_engine::ifsd_bounds_the_card_s_information_fields` |
| M54b | the IFSD bound is removed on the later blocks of a chain (not caught by the first version of the tests; `ifsd_also_bounds_the_later_blocks_of_a_chained_response` was added and failed under it) | `t1_engine::ifsd_also_bounds_the_later_blocks_of_a_chained_response` |
| M55 | an EDC error is answered with the `0010` code | `t1_engine::a_bad_lrc_after_an_i_block_is_answered_with_r_n_r_and_the_edc_code`, `a_character_parity_error_is_answered_with_the_edc_code` |
| M56 | an S(IFS response) with another INF is accepted | `t1_engine::an_s_ifs_response_with_a_different_inf_does_not_set_ifsd_and_the_request_is_repeated` |
| M57 | S(ABORT response) is sent but the abort is not recorded | `t1_engine::an_abort_request_from_the_card_is_answered_and_ends_the_transaction` |
| M58 | IFSD is not set when the card answers our S(IFS request) | `t1_engine::the_interface_device_s_ifs_request_sets_ifsd_when_answered`, `ifsd_bounds_the_card_s_information_fields`, `resynchronisation_restores_the_initial_ifsc_and_ifsd` |
| M59 | the failure count is not cleared by a good I-block | `t1_engine::a_good_block_clears_the_failure_count` |
| M60 | a repeated R-block is sent with the ack code | `t1_engine::failing_at_the_start_of_the_protocol_goes_straight_to_a_warm_reset`, `three_failures_in_a_row_make_s_resynch_request_and_the_response_resets_the_protocol` |
| M61 | an empty I-block inside a chain is refused | `t1_engine::an_empty_i_block_may_sit_inside_a_chain` |

## Corrections from ISO/IEC 7816

Read against ISO/IEC 7816-4:2005 and ISO/IEC 7816-3:2006 (a local copy of the ISO text; later editions of 7816-4
exist and the current one is not recorded):

- **GET RESPONSE carries the same CLA as the command.** `GetResponseCla::FollowCommand` cleared bit 5 of the command
  CLA. ISO/IEC 7816-4:2005 §5.1.3 says GET RESPONSE after `61XX` uses the same CLA, §5.1.1 makes bit 5 a chaining
  flag only in `00` to `1F` and `40` to `7F`, and ISO/IEC 7816-3:2006 §12.2.1 keeps the chaining CLA on every TPDU of
  a non-last chain pair. Clearing the bit therefore altered proprietary-class bytes (`90` became `80`) and a caller
  CLA with bit 5 set. Now the CLA is sent unchanged; for a finished chain and a plain `00` or `0C` command the bytes
  on the wire are the same as before. Test `traffic::get_response_carries_the_same_cla_as_the_command` failed on the
  old code (written first) and fails under `M30`. The API is unchanged; the variant name and its documentation now
  say "unchanged".
- **The `6Cxx` idempotence note.** The README said the corpus does not say whether a card may execute a command and
  then answer `6Cxx`. It does say the process is aborted and non-volatile memory unchanged; see Idempotence above.
- **Not a correction, a tension.** SP 800-73-5 Part 2 sends `00 C0` after a `0C` command; ISO/IEC 7816-4:2005 §5.1.3
  says the same CLA. The PIV profile and the base standard disagree on that point; `Fixed(0x00)` follows the profile.
