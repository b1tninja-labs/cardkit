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
command). The `t1` module uses `apdu_core::t1` (block framing, the LRC, the parameters read from an Answer-to-Reset) and nothing else. It must not depend on USB, CCID or PIV, and without the `pcsc` feature (below) it does no I/O. Another transport implements `Transmit` and lives in its own crate,
and PIV meaning belongs to `piv-model` and `piv-applet`. It does not depend on either.

## Public API (names)

- Transport: `Transmit` (`type Error`, `capabilities`, `transmit`), `Capabilities` (`max_command`, `max_response`,
  `extended`, `reader_resolves`; `SHORT_APDU`, `EXTENDED_APDU`, `with_*`; `Default` is `SHORT_APDU`).
- Procedure: `exchange`, `Buffers` (`command`, `response`).
- Logical channels, opt-in: `LogicalChannels` (`new`, `for_card`, `from_sources`, `is_open`, `mark_open`, `mark_closed`, `reset`,
  `check`, `check_opening`, `record`), `exchange_tracked`, `ChannelNotOpen`, `OpenRefused`.
- Rules: `Policy` (`chaining`, `wrong_le`, `max_get_response`, `get_response_cla`, `chain_chunk_len`, `oversize`, `short_fields_only`, `channels`; `DEFAULT`, `with_*`, `for_card`, `for_stated`), `Chaining`
  (`Never`, `WhenNeeded`), `Oversize` (`Chain`, `Envelope`), `WrongLe` (`Resend`, `Report`), `GetResponseCla` (`FollowCommand`, `Fixed`),
  `DEFAULT_MAX_GET_RESPONSE`, `DEFAULT_CHAIN_CHUNK_LEN`.
- T=1 engine, in the module `t1` (`apdu_exchange::t1`): `T1Engine` (`new`, `step`, `ifsc`, `ifsd`), `Event` (`Start`, `StartIfsRequest`,
  `StartResynch`, `Received`, `Corrupt`, `Timeout`), `Step` (`Send`, `Done`, `WarmReset`), `T1Error`, `MAX_CONSECUTIVE_FAILURES`,
  `MAX_RESYNCH_ATTEMPTS`. Sans-IO, interface-device side; it sits below `Transmit`; `ccid-usb`'s `T1Reader` wires it to a reader.
- T=1 card side, in the module `t1_card` (`apdu_exchange::t1_card`): `T1Card` (`new`, `step`, `request_abort`, `ifsc`, `ifsd`), `CardEvent` (`Received`, `Corrupt`, `Respond`,
  `RequestWtx`, `RequestIfs`), `CardStep` (`Send`, `Command`, `Wait`, `Aborted`), `MAX_ANSWERED_FAILURES`, `MAX_IFS_RETRANSMISSIONS`.
  For a turn between the blocks of a chain: `set_chain_turns` (off by default), `chain_turn`, `ChainTurn` (`Command`, `Response`).
- T=0 card side, in the module `t0_card` (`apdu_exchange::t0_card`): `T0Card` (`new`, `step`, `reset`, `held_len`), `CardEvent`
  (`Character`, `Transfer`, `Refuse`, `Respond`, `Null`), `CardStep` (`Receive`, `Header`, `Command`, `Send`), `Transfer` (`Incoming`,
  `IncomingThenOutgoing`, `Outgoing`), `CardError`, `TX_LEN`, `MAX_COMMAND_LEN`. After each header the application says which way the
  data goes; the card then hands over a command APDU and maps the response APDU onto `61xx`, GET RESPONSE and `6Cxx`. Short cases,
  and extended commands that come by ENVELOPE (`command` must then hold `9 + Nc` bytes). Sans-IO, no allocation.
- PPS, in the module `pps`: `PpsExchange` (`new`, `for_atr`, `step`), `PpsEvent`, `PpsStep` (`Send`, `Receive`, `Proceed`, `Deactivate`), `PpsFailure`, `PpsExchangeError`, `pps_waiting_time`, `PPS_WAITING_TIME_ETU`. The frame type is `apdu_core::Pps`.
- PPS, card side, in the module `pps_card`: `PpsCard` (`new`, `step`), `PpsCardEvent`, `PpsCardStep` (`Receive`, `Send`, `NotPps`, `Mute`), `PpsRefusal`, `PpsCardError`.
- Card session, in the module `card_session`: `CardSession` (`new`, `step`, `deactivate`, `protocol`, `speed`, `negotiated`, `t0`, `t1`, `t1_mut`, `set_chain_turns`, `t0_waiting_time`, `t1_timing`), `CardSessionEvent`, `CardSessionStep`, `CardSessionError`, `CardMute`, `ResetKind`, `Speed`, `TX_LEN`. Reset, Answer-to-Reset, PPS or the first protocol character, then `T0Card` or `T1Card`, character by character; `then` of a `Send` says when to change speed. Sans-IO, no allocation.
- Warm reset, in the module `reset`: `warm_reset_allowed`, `judge_reset_answer`, `ResetAnswer`, `RESET_LOW_CYCLES`, `RESET_IO_HIGH_CYCLES`, `RESET_ANSWER_MAX_CYCLES`, `WARM_RESET_MIN_CYCLES_AFTER_T0`.
- T=0 engine, in the module `t0` (`apdu_exchange::t0`): `T0Engine` (`new`, `step`), `Tpdu` (`incoming`, `outgoing`, `from_command`, `header`, `direction`, `p3`, `ne`, `outgoing_len`), `Event` (`Start`, `Character`, `Timeout`), `Step` (`Send`, `Receive`, `Done`), `T0Error`, `Direction`, `Procedure`, `classify`. One command TPDU, short cases 1 to 4 only; `61xx`/`6Cxx` stay with `exchange`; parity repetition and timing are the driver's. Sans-IO, below `Transmit`.
- T=0 APDU driver, in the module `t0_driver` (`apdu_exchange::t0_driver`): `T0Driver` (`new(command, options, scratch)`, `step`), `T0Options` (`policy`, `get_response_le`; `DEFAULT`, `with_*`), `GetResponseLe` (`Sw2`, `MinNeNx`), `DriverError`. Sans-IO, below `Transmit` (`ccid-usb`'s `T0Reader` wires it to a reader); it reads `Policy::chaining`, `wrong_le`, `max_get_response` and `get_response_cla` and ignores `chain_chunk_len` and `oversize`.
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
   whole APDU is within `max_command`; else extended if `extended` is set and it fits. Otherwise, if the data is too
   long, or there are two or more bytes of it and the Le fits beside one of them but not beside all, the command is
   CHAINED (`Policy::chaining` permitting): CLA chaining bit set on every command but the last, data in chunks of at most `Policy::chain_chunk_len` bytes (255 by default; more only on an extended
   transport; fewer when `max_command` leaves no room for Lc and Le), Le only on the last. The last command is cut as
   short as it takes to carry the Le, down to one byte (253 data bytes with Le 512 on a 261-byte extended transport
   go as 1 + 252). On a `max_command` of 6, where keeping room for an Le would leave no data byte, the pieces take
   that byte. A command that no form can carry because of its Le (above 256 on a short-only
   transport) is `Error::Apdu(LeOutOfRange)`, never clamped and never chained. With `Policy::oversize` set to
   `Oversize::Envelope` the command is not chained but carried in ENVELOPE commands (see Deviations).
2. **Chain failure.** If a command of the chain other than the last does not answer `9000`, nothing more is sent
   and that status is returned (with that response's data, normally none). `61xx` on a non-final command is
   returned too, not followed.
3. **`61xx`.** GET RESPONSE with Le = SW2 (`00` meaning 256) is sent and its data appended, until the status is
   not `61xx`, at most `max_get_response` times (default 256, which carries 64 KiB in 256-byte pieces); one more
   is `Error::GetResponseLimit`.
4. **`6Cxx`.** On the final command, the same command is resent once with Le = SW2 (`00` meaning 256). A second
   `6Cxx` is `Error::RepeatedWrongLe`. `WrongLe::Report` turns the resend off: it is the caller's opt-out where a
   resend could run the command twice (see Idempotence).
5. **Reader resolves.** With `Capabilities::reader_resolves` set (a transport that resolves both statuses itself) neither step 3 nor
   step 4 happens: whatever status the reader returns is returned.
6. **Bounds and errors.** The caller's output buffer full is `Error::OutputFull`; the transport's own error is
   `Error::Transport(e)` unchanged. Any card status other than `9000` that is not acted on above is returned in
   the `Response`, not as an error.

## Deviations from `docs/design/layers.md`

- **Who resolves `61xx` and `6Cxx`.** The notes say the exchange layer "must be level-aware or idempotent". It is
  both: `reader_resolves` says what the transport knows, and the host loop does nothing on a status that is not
  `61xx`/`6Cxx`, so a reader that already resolved it looks like `9000` and costs nothing. The default is
  host-resolves (`false`). A PC/SC transport cannot know the level (the PC/SC capability lists have no
  such item, PC/SC Part 3 §3.1.1.2 and Part 10 §2.6.14) and leaves it `false`.
- **GET RESPONSE class.** The notes do not say. SP 800-73-5 Part 2 shows `00 C0 ...` in every example, including
  Table 25 and §4.2.6, where the command it follows has CLA `0C` (secure messaging). The default
  (`GetResponseCla::FollowCommand`) sends the CLA of the command unchanged, which is the rule of ISO/IEC
  7816-4:2005 §5.1.3 and what CCID's `bClassGetResponse = FFh` does. It equals `00` for a plain command and for a
  finished chain (the last command of a chain has bit 5 clear), but sends `0C C0` after a `0C` command, which
  SP 800-73-5 Part 2 does not. Use `GetResponseCla::Fixed(0x00)` for secure messaging.
- **Chunks are short unless the caller asks.** By default a chain uses short commands of at most 255 data bytes even
  on an extended-capable transport. `Policy::with_chain_chunk_len(n)` with `n` above 255 makes the chunks extended,
  up to `n`, `max_command` less 9 and 65535, on a transport that declares `extended` only (a short-only transport
  is clamped to 255). ISO/IEC 7816-4:2005 §5.1.1.1 says nothing of the length of a chunk and does not forbid the
  extended form in a chain, and §5.1 lets a card take extended fields only if it states the capability (Table 88);
  the chunk length is this crate's policy and the capability is applied only if the caller passes it to `Policy::for_card` or `Policy::for_stated`: otherwise use it only for a card known to take them.
- **ENVELOPE is opt-in.** `Policy::with_oversize(Oversize::Envelope)` splits a command that does not fit one APDU
  by ENVELOPE (INS `C2`) instead of by chaining: the command is encoded in the extended form and cut into segments
  of at most 255 bytes, each the data field of `CLA C2 00 00 Lc`. ISO/IEC 7816-3:2006 §12.2.7 and §12.2.8 describe
  this as the interface device's mapping of an extended APDU onto T=0 and ISO/IEC 7816-4:2005 §7.6.2 defines the
  command; neither says a host may do it one level up, so it is a choice of the caller. Every segment but the last
  must answer `9000`, a first `6D00` (not supported) and any other status stops the exchange and is returned, and the
  last ENVELOPE carries the command's Le, with `61xx` handled as for any command; after a `6Cxx` the whole string is
  sent again with Le = SW2. `Chaining::Never`
  forbids it too. What the standard leaves to this crate: CLA is the command's own on every ENVELOPE, P1-P2 are
  `00`, no segment ends exactly before the Le in the string (a command with an Le is refused where the transport takes only
  one byte of the string at a time), no empty ENVELOPE ends the string, and the Le on the last ENVELOPE equals the Le inside the encapsulated
  APDU (a card that wants the data fetched by GET RESPONSE after a `9000`, 7816-3 §12.2.8 case 4E.1 b, is not served).
  A BER-TLV object (INS `C3`) goes as one `apdu_core::envelope` command through `exchange`, chained when it is long.
  Not built: ENVELOPE for secure messaging (7816-4 Annex B.5).
- **GET RESPONSE is not bounded by Ne.** The crate sends Le = SW2 (7816-4 §5.1.3, SP 800-73-5 Part 2 §4.2.6).
  ISO/IEC 7816-3:2006 §12.2.5 case 4S.3 and §12.2.6 d) send `min(Nx, Ne less what was received)` and stop at Ne,
  which would cut a PIV object read with Le `00` at 256 bytes. The profile and the TPDU mapping differ; the crate
  follows the profile.
- **Chaining edits bit 5 of any CLA.** 7816-4 §5.1.1.1 defines it for the interindustry class only; on a proprietary
  class byte (`80` to `FE`) or a reserved one (`20` to `3F`) the bit is not a chaining flag. Not refused.
- **Data of an intermediate `9000` is discarded.** SP 800-73-5 Part 2 A.4.1 Response 1 shows none.
- **`6Cxx` is corrected only on the command, not on GET RESPONSE.** A `6Cxx` answering a GET RESPONSE that this
  crate sent is returned as the status (7816-4 §5.1.3 would allow a resend; declining is policy). One that answered
  a reader's GET RESPONSE cannot be told from one to the command and is treated as that (see Idempotence). A `6Cxx` answering a command with no Le is returned too, not resent (there is no Le to correct).
- **Maximum sizes.** `Capabilities::max_command` and `max_response` bound the encoded command and the response; the
  transport's response buffer is passed to it capped at `max_response`. The Le of GET RESPONSE is at most
  `max_response` less 2, so that its answer fits one response (a short level CCID reader with a small
  `dwMaxCCIDMessageLength`); with `max_response` of 2 or less nothing is fetched and the `61xx` is returned. A
  smaller Le means more GET RESPONSE commands, counted against `max_get_response`. The Le of the command itself is
  the caller's and is not cut.

## Idempotence: what can be repeated safely

- **A status check is free.** After every response the loop looks at the status; `9000` or any status other than
  `61xx` and `6Cxx` ends it with no further traffic. So the host loop is safe over a reader that already sent GET
  RESPONSE or resent a `6Cxx`: it sees the final status and does nothing.
- **GET RESPONSE is not repeated.** The card holds its pending output until the next command; this crate sends each
  GET RESPONSE once and never again. A GET RESPONSE whose response was lost cannot be re-fetched safely
  (ISO/IEC 7816-4:2005 §7.6.1 does not say). A failed exchange must be restarted from the command.
- **A failed exchange by ENVELOPE leaves part of a string in the card: reset the card before beginning again.** A
  string has no start marker (ISO/IEC 7816-3:2006 §12.2.7), so `T0Card` appends the segments of a second attempt to
  what it holds, and can run a command that was never sent and answer it `9000`: with Nc = 503, the second ENVELOPE
  lost, the retry's first ENVELOPE makes up the 510 bytes. Nothing in `exchange`, `T0Driver` or the card detects
  this, and neither host sends anything to clear the card first: what another card does with an empty ENVELOPE
  outside a string is not stated. After any error from an exchange that sent an ENVELOPE, reset the card (and select
  the application again) before retrying.
- **The command is not idempotent in general.** A chain re-executes on restart; SP 800-73-5 Part 2 §3.2.4 says an
  interrupted GENERAL AUTHENTICATE chain has no effect on the card. After `6Cxx` the command is sent a SECOND time,
  with a different Le. `6Cxx` means the card aborted the process, and ISO/IEC 7816-4:2005 §5.1.3 says non-volatile
  memory is unchanged for every SW1 `6X` except `63` and `65`, so the first attempt did not change it; ISO/IEC
  7816-3:2006 §12.2.1 (Table 14) also calls it "process aborted". The standards are silent on volatile state and on
  work a card may have done before aborting (a signature computed and discarded, a counter in RAM). For a command
  with such side effects set `WrongLe::Report` and handle `6Cxx` yourself.
- **One `6Cxx` is not a refusal of the command.** A T=0 reader at an APDU level sends GET RESPONSE itself, and after a
  `61xx` it maps the status of that second exchange onto the response APDU unchanged (ISO/IEC 7816-3:2006 §12.2.5
  case 4S.3). If that status is `6Cxx`, the command has already run, the host sees only `6Cxx`, and the default
  policy resends the command. `WrongLe::Report` is the opt-out; this is an `[open]` row in `ROADMAP.md`.
- **Chaining is caller-controlled.** `Chaining::Never` guarantees a command is never split; one that needs it fails
  with `ChainingNotAllowed` before anything is sent.

## Sources

SP 800-73-5 Part 2 and CCID 1.1 were read, and ISO/IEC 7816-4:2005 and ISO/IEC 7816-3:2006 from a
local copy of the ISO text (7816-4 has later editions; which is current is not recorded). The PC/SC specification
was read on 2026-12-29 through the `primarysource` `pcsc` collection.
Rows read against ISO that could not be promoted say why. The rows on chaining, `6Cxx`, GET RESPONSE and ENVELOPE
were re-read on 2026-12-15 through the `primarysource` ISO collection (7816-4:2005 §5.1, §5.1.1, §5.1.1.1, §5.1.3,
§7.6.1, §7.6.2, §8.1.1.2.7; 7816-3:2006 §12.2.1 to §12.2.8). Table 82 (ENVELOPE) is extracted with its labels shifted
against its values, so what rests on it is `[unread]`. Where the standard is silent the roadmap says CRATE POLICY.

## Mutations

`ROADMAP.md` cites mutation ids. Each was applied once to `src/`, the edit confirmed by printing the changed line,
`cargo test -p apdu-exchange --no-fail-fast` run, a test seen to fail, and the file restored from a copy kept
outside the repository and checked with `diff`. `M21` was not used. `M38` to `M61` belong to `src/t1.rs` and are caught by `tests/t1_engine.rs`. `M62` to `M72` belong to the ENVELOPE option and the form of the `6Cxx` resend; each was applied to `src/exchange.rs` by a script that checked the edited text occurs once, run with `cargo test -p apdu-exchange --no-fail-fast`, and the file restored from a copy kept outside the repository and compared with `cmp`. `M30` is the break of the corrected GET RESPONSE class rule. `M91` to `M122` belong to `src/t0_driver.rs` and are caught by `tests/t0_driver.rs`, except `M118`, which edits `src/t0.rs` (the same break as `M73`) and is caught by the driver's tests too; `M104`, `M112` and `M114` were not used (`M104` and `M112` were found equivalent and the code that carried them was removed or kept as documentation; see the roadmap). Each was applied by a script that checked the edited text occurs once, run with `cargo test -p apdu-exchange --test t0_driver --no-fail-fast`, and the file restored from a copy kept outside the repository and compared with `cmp`; `M111` is two edits applied together. `M73` to `M90` belong to `src/t0.rs` and are caught by `tests/t0_engine.rs`; each was applied by a script that checked the edited text occurs once, run with `cargo test -p apdu-exchange --test t0_engine --no-fail-fast`, and the file restored from a copy kept outside the repository and compared with `cmp`.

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
| M62 | ENVELOPE segments are 254 bytes, not 255 | `traffic::a_300_byte_command_goes_in_two_envelopes_of_255_and_52_bytes`, `the_envelope_segments_are_the_extended_encoding_of_the_command`, `the_last_envelope_carries_the_le_and_its_response_is_the_response`, `a_first_6d00_means_no_envelope_support_and_is_returned_unchanged`, and four more |
| M63 | the ENVELOPE instruction is `C3` | `traffic::a_300_byte_command_goes_in_two_envelopes_of_255_and_52_bytes` and eight more |
| M64 | the encapsulated APDU leaves its Le out | `traffic::the_last_envelope_carries_the_le_and_its_response_is_the_response`, `the_envelope_segments_are_the_extended_encoding_of_the_command`, `a_6cxx_after_the_last_envelope_sends_the_whole_string_again_with_le_sw2` |
| M65 | the Le is put on every ENVELOPE, not only the last | `traffic::the_last_envelope_carries_the_le_and_its_response_is_the_response`, `the_envelope_segments_are_the_extended_encoding_of_the_command`, `a_6cxx_after_the_last_envelope_sends_the_whole_string_again_with_le_sw2` |
| M66 | a middle ENVELOPE that does not answer `9000` does not stop the exchange | `traffic::a_first_6d00_means_no_envelope_support_and_is_returned_unchanged`, `an_envelope_that_does_not_answer_9000_ends_the_exchange` |
| M67 | `Oversize::Envelope` chains | `traffic::a_300_byte_command_goes_in_two_envelopes_of_255_and_52_bytes` and nine more |
| M68 | `Chaining::Never` is ignored by the ENVELOPE split | `traffic::chaining_never_forbids_the_envelope_split_too_and_sends_nothing` |
| M69 | the check that the last ENVELOPE can carry the Le is dropped (the refusal comes after segments were sent) | `traffic::an_envelope_refusal_happens_before_anything_is_sent` |
| M70 | the `6Cxx` resend of a command that was sent extended stays extended even when it fits the short form | `traffic::a_6cxx_resend_is_short_when_the_command_fits_the_short_form` |
| M71 | the two bytes of the extended Lc in the encapsulated APDU are swapped | `traffic::a_300_byte_command_goes_in_two_envelopes_of_255_and_52_bytes` and eight more |
| M72 | a command too large for one APDU is sent by ENVELOPE whatever the policy says (the default must chain) | 25 chain tests, among them `traffic::the_default_policy_chains_and_the_envelope_policy_does_not` and `sp800_73_vectors::table_24_chain_then_61_08_then_get_response_08` |
| M73 | Le 256 maps to `P3 = FF` instead of `00` | `case_2s_p3_is_the_le_byte_and_256_is_zero` and three more |
| M74 | `P3 = 00` in an outgoing transfer is 0 bytes, not 256 | `case_2s_p3_is_the_le_byte_and_256_is_zero`, `outgoing_p3_zero_is_256_bytes`, `buffers_are_checked_before_anything_is_sent` |
| M75 | the ACK for one byte is INS xor `01` instead of INS xor `FF` | `table_11_classes_hold_for_every_byte_and_every_valid_ins` and four more |
| M76 | `60` is not recognised as NULL | `null_bytes_request_no_action_and_may_repeat` and three more |
| M77 | ACK = INS xor `FF` sends all remaining incoming data | `incoming_ack_ins_xor_ff_sends_one_byte_at_a_time` |
| M78 | ACK = INS xor `FF` on an outgoing transfer expects all remaining bytes | `outgoing_ack_ins_xor_ff_receives_one_byte_then_a_procedure_byte` |
| M79 | after the data bytes the engine goes idle instead of waiting for a procedure byte | `outgoing_ack_ins_receives_p3_bytes_then_a_procedure_byte` and four more |
| M80 | case 4S forgets the Le it cut off | `case_4s_cuts_off_le_and_keeps_it_for_the_get_response` |
| M81 | INS `9X` accepted | `cla_ff_and_ins_6x_9x_are_invalid_in_the_header` |
| M82 | a time-out is ignored | `a_time_out_at_any_point_is_the_card_showing_disapproval` |
| M83 | CLA `FF` accepted | `cla_ff_and_ins_6x_9x_are_invalid_in_the_header` |
| M84 | Le 257 accepted as a short Le | `extended_forms_and_bad_le_are_refused` |
| M85 | SW1 `9X` not recognised | 11 tests, among them `sw1_of_9x_and_6x_ends_the_command_with_no_data_action` |
| M86 | a `Busy` refusal ends the running command | `events_out_of_state_are_refused_and_a_refusal_does_not_end_the_command` |
| M87 | NULL is treated as an invalid procedure byte | `null_bytes_request_no_action_and_may_repeat`, `outgoing_ack_ins_xor_ff_receives_one_byte_then_a_procedure_byte` |
| M88 | after SW1 the engine does not wait for SW2 | 13 tests, among them `sw2_has_no_restriction_and_60_as_sw2_is_not_a_null_byte` |
| M89 | the response-buffer check is off by one | `buffers_are_checked_before_anything_is_sent` |
| M90 | incoming data is cut to 5 bytes when `tx` is large enough for the whole | `buffers_are_checked_before_anything_is_sent` |
| M91 | GET RESPONSE after `9000` of a case 4 command asks P3 = Ne with no clamp to 256 (Ne above 256 must give `00`) | `case_4e_1_cuts_le_and_asks_p3_zero_when_ne_is_above_256` |
| M92 | the `6Cxx` re-issue is not cut at Ne | `case_2s_6c_with_na_above_ne_keeps_only_the_first_ne_bytes` and two more |
| M93 | no GET RESPONSE after `9000` to a case 4 command | six tests, among them `case_4s_9000_is_followed_by_get_response_with_p3_ne` |
| M94 | under `MinNeNx` P3 is Nx, not min(Nx, Nm) | `min_rule_sends_p3_min_nx_nm_and_stops_at_ne`, `case_2e_2_nm_caps_the_get_response_under_the_min_rule` |
| M95 | under `MinNeNx` Nm = 0 does not stop the loop | `min_rule_with_nm_zero_returns_the_trailer_of_the_last_tpdu` |
| M96 | a `6Cxx` answering the GET RESPONSE of a `61xx` is resent | `a_6c_after_get_response_for_61xx_is_not_resent` |
| M97 | the `6Cxx` re-issue may repeat | `a_6c_is_resent_once_and_report_sends_nothing` |
| M98 | a non-last ENVELOPE may answer any status | `case_3e_2_6d00_to_the_first_envelope_is_returned_unchanged`, `case_3e_2_a_failure_of_a_middle_segment_ends_the_command` |
| M99 | the string cut into ENVELOPEs keeps the Le | `case_4e_2_envelopes_then_get_response_with_the_le_cut_off` |
| M100 | `Chaining::Never` does not forbid ENVELOPE | `the_envelope_policy_scratch_and_limits_are_checked_before_anything_is_sent` |
| M101 | ENVELOPE starts at 256 data bytes, not 255 | `exactly_255_bytes_is_not_an_envelope_and_256_is` and two more |
| M102 | `GetResponseCla::Fixed` is ignored | `get_response_cla_follows_the_command_or_is_fixed` |
| M103 | the GET RESPONSE limit is off by one | `the_get_response_limit_is_enforced_and_zero_forbids_it` |
| M105 | `ResponseBufferTooSmall` leaves out the bytes already accepted | `a_response_buffer_too_small_for_the_next_tpdu_is_reported_with_the_total` |
| M106 | the cut at Ne of a re-issued TPDU is kept for the next TPDU | `the_cut_at_ne_of_a_resend_does_not_outlive_that_tpdu` |
| M107 | the first TPDU of case 2E.2 carries `P3 = Ne` unclamped (refused above 256) | four tests, among them `case_2e_2_asks_p3_zero_then_get_response_while_61xx` |
| M108 | `6Cxx` is never re-issued (the check reads `6D`) | eight tests, among them `case_2s_6c_resends_the_same_command_with_p3_sw2` |
| M109 | under `MinNeNx` Nm ignores the bytes already received | `min_rule_sends_p3_min_nx_nm_and_stops_at_ne` and two more |
| M110 | the header TPDU of a case 4 command is built with its Le (an Le above 256 is then refused as extended) | `case_4e_1_61xx_continues_as_case_2e_2_d`, `case_4e_1_cuts_le_and_asks_p3_zero_when_ne_is_above_256` |
| M111 | any `6X` status after a case 4 command's first TPDU starts a GET RESPONSE with P3 = SW2 (two edits: the guard and the use of `get_response_for`, which alone would absorb the first) | `case_4s_first_status_6x_other_than_61_62_63_is_returned_unchanged`, `case_4s_62_63_and_other_9x_are_returned_unchanged`, `case_4e_2_6x_to_the_last_envelope_is_returned` |
| M113 | cases 1 and 3 are treated as having an Ne of 1 (GET RESPONSE follows `9000` and `61xx`) | `case_1_is_one_header_and_the_status` and four more |
| M115 | only one byte of each TPDU's data is accepted | 22 tests, among them `case_2s_reads_ne_bytes_and_the_status` |
| M116 | `GetResponseLe::Sw2` behaves as `MinNeNx` | `sw2_rule_follows_61xx_to_the_end_and_never_cuts_at_ne` and two more |
| M117 | `GetResponseLe::MinNeNx` behaves as `Sw2` | `min_rule_sends_p3_min_nx_nm_and_stops_at_ne` and two more |
| M118 | (`src/t0.rs`) Le 256 maps to `P3 = FF` | seven driver tests, among them `case_2e_1_ne_up_to_256_is_case_2s` |
| M119 | the last byte of the encoded APDU is dropped before the ENVELOPE split | `case_3e_2_goes_in_envelopes_of_at_most_255_bytes` and two more |
| M120 | the status of a case 1 or 3 command is replaced by `9000` | `case_3e_2_the_status_of_the_last_envelope_is_the_response`, `a_61xx_to_a_case_3_command_is_returned_not_followed` |
| M121 | Le 0 is accepted | `the_envelope_policy_scratch_and_limits_are_checked_before_anything_is_sent` |
| M122 | 65 536 data bytes are accepted as an extended Lc | `the_envelope_policy_scratch_and_limits_are_checked_before_anything_is_sent` |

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

### Pass of 2026-12-15 (ISO/IEC 7816-4:2005 and 7816-3:2006 through `primarysource`)

Every `[unread]` or `[open]` row that named 7816-4 was re-read. Nothing in the code disagreed with the standard, and no
code was changed to correct it; what changed is the evidence and one new feature:

- The chain-stop rule, the single `6Cxx` retry and the decline of a resend after `6Cxx` answering GET RESPONSE are
  not stated by either standard (7816-4 §5.1.1.1 specifies the card only for a chain that is completed; §5.1.3 says
  the command "may" be re-issued). They stay `[unread]` and say CRATE POLICY. Resend safety is confirmed for
  non-volatile memory only (§5.1.3) and stays documentation. The GET RESPONSE class rule (same CLA, §5.1.3) was
  confirmed unchanged.
- Found while reading: §5.1.3 says the re-issue after `6Cxx` uses SW2 "as short Le field". The code already resends in
  the short form whenever the command fits it; that had no test and now has one (`M70`). The earlier text here, that an
  extended command is "resent in the extended form", is true only for data above 255 bytes, where a short Le cannot
  be combined with an extended Lc; that case is policy (the standard gives no form for it).
- ENVELOPE is built (`Oversize::Envelope`, above). 7816-4:2005 does define it (§7.6.2, INS `C2`), and 7816-3:2006
  §12.2.7 and §12.2.8 say how an extended command is split into it; chunking of the command data field by INS `C2`/`C3`
  with a CLA chaining bit is not what the standard says, so the segments are of the whole encoded APDU.
- Two tensions are recorded in the roadmap and left alone: GET RESPONSE is not bounded by Ne as 7816-3 §12.2.5 and
  §12.2.6 d) bound it, and chaining edits bit 5 of any CLA.

### T=1 CRC in the engine

Ids `M123` and `M124`, applied once each to `src/t1.rs`, `cargo test -p apdu-exchange --test t1_engine` run, the file restored from a copy outside the
repository and compared with `diff`.

| Id | Mutation | Caught by |
|---|---|---|
| M123 | the engine encodes every block it sends with the LRC | `t1_engine::the_engine_runs_with_the_crc_epilogue` |
| M124 | the engine parses every block it receives with the LRC | `t1_engine::the_engine_runs_with_the_crc_epilogue` |

### T=1 chain abortion by the interface device

Ids `M125` to `M131`, applied once each to `src/t1.rs`, `cargo test -p apdu-exchange --test t1_engine` run, the file restored from a copy outside the
repository and compared with `diff`. Ids are the next free after `M124`.

| Id | Mutation | Caught by |
|---|---|---|
| M125 | the abort request is not honoured in place of the R-block of a chained response | `t1_engine::the_interface_device_aborts_a_chained_response_with_s_abort_request` |
| M126 | the abort request is not honoured in place of the next piece of a chained command | `t1_engine::the_interface_device_aborts_a_chained_command_in_place_of_the_next_piece` |
| M127 | S(ABORT response) completes the exchange instead of ending it with `Aborted` | `t1_engine::the_interface_device_aborts_a_chained_response_with_s_abort_request`, `t1_engine::the_interface_device_aborts_a_chained_command_in_place_of_the_next_piece` |
| M128 | the request is sent as S(WTX request) | `t1_engine::an_unanswered_s_abort_request_is_sent_again` and the two tests above |
| M129 | `Event::Start` does not clear a pending abort request | `t1_engine::an_abort_request_needs_a_transaction_and_does_not_outlive_it` |
| M130 | a card S-request is answered while our S(ABORT request) is outstanding | `t1_engine::a_card_s_request_while_our_abort_is_outstanding_is_not_its_answer` |
| M131 | `request_abort` is accepted with no transaction | `t1_engine::an_abort_request_needs_a_transaction_and_does_not_outlive_it` |

### Timing helpers

Ids `M132` to `M142`, applied once each to `src/timing.rs`, `cargo test -p apdu-exchange --test timing` run, the file restored from a copy outside the
repository and compared with `diff`. (The first try at `M132` did not compile and was replaced by the edit listed.)

| Id | Mutation | Caught by |
|---|---|---|
| M132 | `T1Timing::bwt` reads BWI plus one | `timing::bwt_is_11_etu_plus_2_to_the_bwi_times_960_times_fd_over_f` |
| M133 | `block_wait` ignores the multiplier | `timing::a_wtx_multiplier_scales_the_whole_bwt_and_a_normal_send_waits_one_bwt` |
| M134 | `cwt` reads BWI in place of CWI | `timing::cwt_is_11_plus_2_to_the_cwi_etu` |
| M135 | the silence of rule 6.1 is always CWT | `timing::the_silence_of_rule_6_1_is_the_larger_of_cwt_and_bgt` |
| M136 | the silence of rule 6.1 is always BGT | `timing::the_silence_of_rule_6_1_is_the_larger_of_cwt_and_bgt` |
| M137 | `T0Timing::wt` uses WI plus one | `timing::the_t0_waiting_time_and_the_other_t0_delays` |
| M138 | `T0Timing::gt` ignores the extra guard time | `timing::the_t0_waiting_time_and_the_other_t0_delays` |
| M796 | `T0Timing::wt` takes `Fi` from the pair in force | `timing::the_t0_waiting_time_takes_fi_from_ta1_not_from_the_pair_in_force` |
| M139 | `completion_after_sw2` is 11 etu | `timing::the_t0_waiting_time_and_the_other_t0_delays` |
| M140 | `cgt` uses the T=0 guard time (N = 255 is 12 etu) | `timing::bgt_is_22_etu_and_cgt_follows_the_extra_guard_time` |
| M141 | `bgt` is 21 etu | `timing::bgt_is_22_etu_and_cgt_follows_the_extra_guard_time` |
| M142 | `command_delay` is always `None` | `timing::the_t0_waiting_time_and_the_other_t0_delays` |

### ENVELOPE last segment

Ids `M143` and `M144`, applied once each to `src/exchange.rs`, `cargo test -p apdu-exchange --test traffic` run, the file restored from a copy outside the
repository and compared with `diff`.

| Id | Mutation | Caught by |
|---|---|---|
| M143 | the last segment is never shortened to fit the transport | `traffic::a_last_envelope_that_needs_the_extended_form_is_cut_short_enough_to_fit` |
| M144 | the cut ignores the shortened last segment and cuts at the segment length | `traffic::a_last_envelope_that_needs_the_extended_form_is_cut_short_enough_to_fit` |

`M162`, applied once the same way: the ENVELOPE split is taken only when the data is too long without the Le.

| Id | Mutation | Caught by |
|---|---|---|
| M162 | `exchange` does not split a command whose data fits one APDU only without its Le | `traffic::data_that_fits_one_apdu_only_without_its_le_still_goes_by_envelope` |

### T=1 card side

Ids `M145` to `M169`, applied once each to `src/t1_card.rs`, `cargo test -p apdu-exchange --test t1_card` run, the file restored from a copy outside the
repository and compared with `diff`. Two further trial edits were not mutations of behaviour (a branch of `on_r` for the executing phase and a reset of the received length when idle were found to repeat what `fail` and the acknowledging arm already did) and the code that carried them was removed.

| Id | Mutation | Caught by |
|---|---|---|
| M145 | the card does not alternate the interface device's expected N(S) | `t1_card::a_chained_command_is_acknowledged_with_r_n_r_and_concatenated`, `t1_card::the_card_and_the_engine_exchange_commands_and_responses_of_every_shape` |
| M146 | the card cuts its response at IFSC instead of IFSD | `t1_card::an_ifs_request_of_the_engine_changes_the_size_of_the_cards_blocks` |
| M147 | the card reads R(N(R)) with N(R) equal to N(S) as an acknowledgement and the other as a request to repeat | `t1_card::a_chained_response_waits_for_the_r_blocks_of_the_interface_device` |
| M148 | the card acknowledges a chained command with the error code `0010` | `t1_card::a_chained_command_is_acknowledged_with_r_n_r_and_concatenated` |
| M149 | the card's blocks carry the received NAD, not its swap | `t1_card::the_addresses_of_the_reply_are_the_swap_of_the_request` |
| M150 | S(RESYNCH request) does not restart the card's N(S) | `t1_card::s_resynch_request_of_the_engine_restarts_the_card` |
| M151 | S(IFS request) is answered but IFSD is not set | `t1_card::an_ifs_request_of_the_engine_changes_the_size_of_the_cards_blocks` |
| M152 | the card falls silent one failure early | `t1_card::the_card_stays_silent_after_the_second_failure_in_succession` |
| M153 | a bad LRC is answered with the code `0010` | `t1_card::an_invalid_first_block_is_answered_with_r_0` |
| M154 | the card does not check the N(S) of the interface device's I-block | `t1_card::a_block_with_the_wrong_n_s_or_too_long_for_ifsc_is_not_taken` |
| M155 | the card does not check LEN against IFSC | `t1_card::a_block_with_the_wrong_n_s_or_too_long_for_ifsc_is_not_taken` |
| M156 | the S(ABORT response) does not report that the exchange was dropped | `t1_card::an_abort_of_the_engine_is_answered_and_drops_the_command` |
| M157 | any S(WTX response) answers S(WTX request), whatever its INF | `t1_card::an_unanswered_wtx_request_is_repeated_when_the_reply_is_invalid` |
| M158 | a response may be given while S(WTX request) is outstanding (the error is a different one) | `t1_card::respond_and_wtx_need_a_command_and_a_response_cannot_outrun_the_wtx_answer` |
| M159 | the card's N(S) does not alternate when the next command acknowledges its last block | `t1_card::the_next_command_acknowledges_the_last_response_block` |
| M160 | an S(WTX request) whose answer is invalid is not repeated | `t1_card::an_unanswered_wtx_request_is_repeated_when_the_reply_is_invalid` |
| M161 | the card answers an invalid block or an R-block while the command runs | `t1_card::an_r_block_while_the_card_is_working_is_not_answered` |
| M163 | a block that arrives while the command runs counts as a failure | `t1_card::r_blocks_while_the_card_is_working_do_not_count_against_a_later_invalid_block` |
| M164 | the last response block is taken as acknowledged before the next command is known to fit | `t1_card::a_next_command_that_does_not_fit_leaves_the_last_response_block_unacknowledged` |
| M165 | S(ABORT request) does not use up the N(S) of the dropped I-block | `t1_card::the_cards_n_s_alternates_past_an_i_block_dropped_by_an_abort` |
| M166 | S(RESYNCH request) does not restart the interface device's expected N(S) | `t1_card::s_resynch_request_restores_the_expected_n_s_and_ifsd` |
| M167 | S(RESYNCH request) keeps the negotiated IFSD | `t1_card::s_resynch_request_restores_the_expected_n_s_and_ifsd` |
| M168 | an IFS of `FF` is taken | `t1_card::only_the_card_asks_for_more_time_and_ifs_00_and_ff_are_not_taken` |
| M169 | a command block that does not fit the buffer is copied anyway (panics) | `t1_card::arbitrary_events_never_panic_and_never_overrun` |
| M170 | a repeated response block loses its more-data bit | `t1_card::a_noisy_line_never_delivers_wrong_bytes_and_always_ends` |

### T=1 chain abortion and the card's requests

Ids `M200` to `M219`, applied once each to `src/t1.rs` (`M200` to `M207`) or `src/t1_card.rs`, `cargo test -p apdu-exchange --test t1_engine --test t1_card` run, by a script that
checked the edited text occurs once and wrote the file back afterwards, compared with `cmp`.

| Id | Mutation | Caught by |
|---|---|---|
| M200 | `T1Error::Aborted` leaves the engine needing a resynchronisation | `t1_engine::an_abort_request_from_the_card_is_answered_and_ends_the_transaction` and others |
| M201 | the card's abort of our chain does not use up our N(S) | `t1_engine::the_card_s_abort_of_our_chain_ends_with_its_r_block` |
| M202 | an R-block with an error code ends the open abort | `t1_engine::an_r_block_after_the_card_aborted_its_own_chain_ends_the_transaction` |
| M203 | an R-block with any N(R) ends the open abort | `t1_engine::the_card_s_abort_of_our_chain_ends_with_its_r_block` |
| M204 | the I-block after the card's abort does not alternate the card's N(S) | `t1_engine::an_abort_request_from_the_card_is_answered_and_ends_the_transaction` |
| M205 | the I-block after the card's abort is taken with any N(S) | `t1_engine::a_chain_sent_after_the_card_s_abort_is_acknowledged_and_discarded` |
| M206 | a chained I-block after the card's abort ends the transaction at once | `t1_engine::a_chain_sent_after_the_card_s_abort_is_acknowledged_and_discarded` |
| M207 | a repeated S(ABORT request) uses up another N(S) | `t1_engine::a_repeated_s_abort_request_is_answered_again_without_using_another_n_s` |
| M208 | the card's abort is not honoured in place of the R-block of a chained command | `t1_card::the_card_aborts_a_chained_command_and_gives_back_the_right_to_transmit` |
| M209 | the card's abort is not honoured in place of the next piece of its response | `t1_card::the_card_aborts_its_own_chained_response` |
| M210 | the card sends no R-block after S(ABORT response) | `t1_card::the_card_aborts_a_chained_command_and_gives_back_the_right_to_transmit` |
| M211 | the card does not report `CardStep::Aborted` | `t1_card::the_card_aborts_its_own_chained_response` |
| M212 | `Respond` does not clear the card's abort request | `t1_card::an_abort_of_the_card_needs_a_chain_and_does_not_outlive_it` |
| M213 | the card's abort request outlives the response it was made in | `t1_card::an_abort_request_of_the_card_lapses_with_the_response_or_a_resynchronisation` |
| M214 | a resynchronisation or abort of the interface device keeps the card's abort request | `t1_card::an_abort_request_of_the_card_lapses_with_the_response_or_a_resynchronisation` |
| M215 | an unanswered S(ABORT request) of the card is followed by an R-block | `t1_card::an_unanswered_s_abort_request_of_the_card_is_sent_again` |
| M216 | the card offers an IFS of `FF` | `t1_card::the_card_offers_a_new_ifsc_while_it_works` |
| M217 | S(IFS response) does not change the card's IFSC | `t1_card::the_card_offers_a_new_ifsc_while_it_works` |
| M218 | `MAX_IFS_RETRANSMISSIONS` 2 | `t1_card::the_card_repeats_its_s_ifs_request_once_and_then_only_listens` |
| M219 | any S(IFS response) answers the card's request, whatever its INF | `t1_card::the_card_repeats_its_s_ifs_request_once_and_then_only_listens` |

### Cutting a split short

`M220` to `M223`, applied once each to `src/exchange.rs`, `cargo test -p apdu-exchange --test split --test traffic`
run, the file restored from a copy outside the repository.

| Id | Mutation | Caught by |
|---|---|---|
| M220 | the chain is not taken when the data fits one APDU only without its Le | `traffic::data_that_fits_one_apdu_only_without_its_le_is_chained`, `split::small_limits_refuse_nothing_a_split_could_send` |
| M221 | the last command of a chain is not cut further to fit | `traffic::the_last_chain_command_is_cut_short_enough_to_carry_the_le`, `split::limits_around_the_short_maximum_refuse_nothing_a_split_could_send` |
| M222 | the pieces keep room for an Le even when that leaves no data byte | `split::small_limits_refuse_nothing_a_split_could_send` |
| M223 | the ENVELOPE segments keep room for an Le even when that leaves no data byte | `split::small_limits_refuse_nothing_a_split_could_send` |

### PPS, warm reset and turns inside a chain

`M240` to `M266`, applied once each to `src/pps.rs` (`M240` to `M251`), `src/reset.rs` (`M252` to `M255`) or
`src/t1_card.rs`, by a script that checked the edited text occurs once, ran `cargo test -p apdu-exchange --test` with
the file's test (`pps`, `reset`, `t1_card`), saw it fail, and wrote the original bytes back.

| Id | Mutation | Caught by |
|---|---|---|
| M240 | the request is sent with a zero PCK | `pps::start_sends_the_request_frame` |
| M241 | a `PPSS` other than `FF` is let pass | `pps::an_erroneous_response_deactivates_as_soon_as_it_is_known` |
| M242 | bit 8 of `PPS0` is let pass | `pps::an_erroneous_response_deactivates_as_soon_as_it_is_known` |
| M243 | bit 7 of `PPS0` does not count towards the length | `pps::the_length_of_the_response_is_taken_from_its_pps0` |
| M244 | the response is judged against itself | `pps::an_unsuccessful_exchange_deactivates` |
| M245 | a time-out is reported as a bad character | `pps::silence_past_the_waiting_time_deactivates` |
| M246 | a bad character is waited past | `pps::a_character_that_cannot_be_read_deactivates` |
| M247 | the exchange stays open after it failed | `pps::an_ended_exchange_takes_nothing_more` |
| M248 | `for_atr` ignores `TA2` | `pps::a_card_in_specific_mode_gets_no_pps` |
| M249 | WT is 960 etu | `pps::the_waiting_time_is_9600_etu_at_the_default_parameters` |
| M250 | a second `Start` gets the wrong error | `pps::events_out_of_order_are_refused` |
| M251 | a refused `Start` leaves the exchange running | `pps::a_short_transmit_buffer_is_refused_and_the_exchange_can_still_start` |
| M252 | a warm reset is allowed at 4 463 cycles | `reset::a_warm_reset_waits_for_ts_and_t0_and_4464_cycles_after_t0` |
| M253 | an answer at 40 000 cycles is late | `reset::an_answer_that_has_not_begun_after_40000_cycles_deactivates` |
| M254 | no answer proceeds | `reset::an_answer_that_has_not_begun_after_40000_cycles_deactivates` |
| M255 | `RST` is held for 40 cycles | `reset::the_figures_of_a_warm_reset` |
| M256 | no turn in a chained command | `t1_card::a_turn_in_a_chained_command_is_given_back_with_the_r_block` and others |
| M257 | no turn in a chained response | `t1_card::a_turn_in_a_chained_response_takes_an_ifs_request_but_no_wtx` and others |
| M258 | turns are on by default | `t1_card::a_chained_command_is_acknowledged_with_r_n_r_and_concatenated` and others |
| M259 | S(WTX request) is taken in a chained response | `t1_card::a_turn_in_a_chained_response_takes_an_ifs_request_but_no_wtx` |
| M260 | `Respond` does not send the held block | `t1_card::an_ifs_request_between_the_blocks_of_a_chained_command` and others |
| M261 | a dropped chain keeps the turn | `t1_card::a_resynchronisation_or_an_abort_of_the_engine_ends_the_turn` |
| M262 | an abort cannot be asked in a turn | `t1_card::an_abort_can_be_asked_during_a_turn` |
| M263 | with turns on, a command piece is acknowledged despite an abort | `t1_card::an_abort_asked_before_the_block_arrives_is_sent_without_a_turn` |
| M264 | a turn is given although an abort is waiting | `t1_card::an_abort_asked_before_the_block_arrives_is_sent_without_a_turn` |
| M265 | the turn is not used up | `t1_card::a_turn_in_a_chained_command_is_given_back_with_the_r_block` and others |
| M266 | with turns on, the next response piece is sent despite an abort | `t1_card::an_abort_can_be_asked_during_a_turn` |

### PPS refusals, card capabilities and ENVELOPE `C3`

`M270` to `M284`, applied once each to `src/pps.rs` (`M270` to `M276`), `src/policy.rs` (`M277` to `M280`, `M284`),
`src/exchange.rs` (`M281`, `M282`) or `apdu-core/src/envelope.rs` (`M283`), `cargo test -p apdu-exchange --test`
with the file's test (`pps` or `card`) run, the original bytes written back.

| Id | Mutation | Caught by |
|---|---|---|
| M270 | a type the card does not offer is proposed | `pps::a_protocol_the_card_does_not_offer_is_not_proposed` |
| M271 | `T=15` is proposed when the card indicates it | `pps::t15_is_not_a_protocol_to_propose` |
| M272 | `F` above `Fi` is let pass | `pps::pps1_lies_within_the_values_of_ta1` and others |
| M273 | `D` above `Di` is let pass | `pps::pps1_lies_within_the_values_of_ta1` and others |
| M274 | the range is taken over the `Fi` codes | `pps::the_pps1_range_is_over_values_not_codes` |
| M275 | a reserved `TA1` is read as the defaults | `pps::a_reserved_pps1_or_ta1_is_not_proposed` |
| M276 | a reserved `PPS1` is read as the defaults | `pps::a_reserved_pps1_or_ta1_is_not_proposed` |
| M277 | no extended length does not restrict the fields | `card::a_card_without_extended_length_gets_short_fields_and_a_chain` and others |
| M278 | no extended length leaves ENVELOPE chosen | `card::a_card_without_extended_length_gets_short_fields_and_a_chain` |
| M279 | no chaining forbids ENVELOPE too | `card::a_card_without_chaining_is_not_sent_a_chain` |
| M280 | no chaining does not forbid the chain | `card::a_card_without_chaining_is_not_sent_a_chain` and others |
| M281 | `exchange` ignores `short_fields_only` | `card::short_fields_only_chains_on_an_extended_transport` |
| M282 | the chaining bit is not set | `card::a_long_data_object_goes_by_envelope_c3_under_command_chaining` and others |
| M283 | ENVELOPE of BER-TLV has INS `C2` | `card::a_data_object_that_fits_goes_in_one_envelope_c3` and others |
| M284 | `for_card` always restricts to short fields | `card::a_card_stating_all_three_leaves_the_policy_alone` and others |
| M285 | a turn is offered in a chained response although an abortion was asked | `t1_card::an_abort_asked_before_a_response_is_acknowledged_is_sent_without_a_turn` |

### Card capabilities: channels, and the T=0 driver

`M286` to `M291`, applied once each to `src/exchange.rs` (`M286`), `src/policy.rs` (`M287`, `M288`) or `src/t0_driver.rs` (`M289` to `M291`) by a script, `cargo test -p apdu-exchange --test` with the file's test (`card` or `t0_driver`) run, the original bytes written back; every mutation compiled. `M288` first survived; the policy limited to the basic channel was added to the test that now catches it.

| Id | Mutation | Caught by |
|---|---|---|
| M286 | `exchange` sends a command for any channel | `card::a_channel_the_card_does_not_offer_is_refused_before_anything_is_sent` |
| M287 | the card's channel bits do not narrow the policy | the same test and `card::the_third_table_is_read_from_the_historical_bytes_of_an_atr` |
| M288 | the card's channel bits widen the policy | `card::a_card_stating_all_three_leaves_the_policy_alone` |
| M289 | the driver sends more than 255 data bytes although short fields only | `t0_driver::short_fields_only_refuses_the_extended_cases` |
| M290 | the driver takes an Le above 256 although short fields only | the same test |
| M291 | the driver sends a command for any channel | `t0_driver::the_driver_refuses_a_channel_the_policy_does_not_allow` |

`M369` to `M390`, applied once each to `src/channels.rs` (`M390` to `src/exchange.rs`) by a script, `cargo test --test channels` run, the original bytes written back; every mutation compiled. `M381` and `M387` first survived; the test of each was extended until it caught it.

| Id | Mutation | Caught by (`tests/channels.rs`) |
|---|---|---|
| M369 | the record refuses no channel | `a_command_on_a_channel_never_opened_is_refused_and_nothing_is_sent` and others |
| M370 | SELECT is refused like any command | `select_opens_the_channel_in_its_class_byte` |
| M371 | MANAGE CHANNEL is let through on a closed channel | `manage_channel_from_a_channel_that_is_not_open_is_refused` |
| M372 | channel 1 is never refused | `a_command_on_a_channel_never_opened_is_refused_and_nothing_is_sent` |
| M373 | a SELECT with the chaining bit opens | `a_select_that_is_not_completed_opens_nothing` |
| M374 | any status is taken for completion | `a_refused_manage_channel_changes_nothing` |
| M375 | SELECT opens nothing | `select_opens_the_channel_in_its_class_byte` |
| M376 | the assigned number is dropped | `a_card_assigned_channel_is_open_until_it_is_closed` |
| M377 | a numbered open records nothing | `a_numbered_channel_is_opened_and_closed_by_p2` |
| M378 | close by CLA records nothing | `a_card_assigned_channel_is_open_until_it_is_closed` |
| M379 | close by P2 records nothing | `a_numbered_channel_is_opened_and_closed_by_p2` |
| M380 | the basic channel can be marked closed | `closing_the_basic_channel_by_any_route_leaves_it_open` |
| M381 | channel 20 leaves a bit set | `reset_and_marks` |
| M382 | `reset` does nothing | `reset_and_marks` |
| M383 | `exchange_tracked` records nothing | `the_record_takes_the_commands_own_status_not_get_responses` and others |
| M384 | `exchange_tracked` does not check | `a_command_on_a_channel_never_opened_is_refused_and_nothing_is_sent` and others |
| M385 | `exchange_tracked` ignores the caller's policy | `the_policy_limit_still_applies_to_a_tracked_exchange` |
| M386 | a class without a channel is taken for channel 2 | `reserved_p1_p2_and_classes_without_a_channel_record_nothing` |
| M387 | reserved P1-P2 closes the channel in CLA | the same test |
| M388 | a class without a channel is refused | `the_basic_channel_and_classes_without_a_channel_are_never_refused` |
| M389 | success is recorded before the exchange | `a_transport_failure_changes_nothing` |
| M390 | `exchange` refuses a channel on its own | `plain_exchange_keeps_no_record_and_sends_any_channel` |

`M391` to `M395`, applied the same way to `src/channels.rs` (`M391` to `M394`) or `src/exchange.rs` (`M395`); every mutation compiled.

| Id | Mutation | Caught by (`tests/channels.rs`) |
|---|---|---|
| M391 | without an answer to the last piece, the returned status is recorded | `a_chain_that_stops_early_records_nothing`, `an_envelope_string_that_stops_early_records_nothing` |
| M392 | the returned status replaces the command's own | `the_record_takes_the_commands_own_status_not_get_responses` |
| M393 | nothing is recorded when the exchange errs | `a_completed_command_is_recorded_even_when_get_response_fails` |
| M394 | the record is given no response data | `an_assigned_number_fetched_by_get_response_is_recorded` and another |
| M395 | the command's own status is not noted | `the_record_takes_the_commands_own_status_not_get_responses` and others |
`M830` to `M848`, applied once each to `src/channels.rs` by a script, `cargo test -p apdu-exchange --test channels` run, the original bytes written back; every mutation compiled.

| Id | Mutation | Caught by (`tests/channels.rs`) |
|---|---|---|
| M830 | `check_opening` refuses nothing | `no_more_channels_are_opened_than_the_card_indicates` and others |
| M831 | `exchange_tracked` does not call `check_opening` | `a_tracked_exchange_sends_nothing_for_a_refused_opening` |
| M832 | one channel more than indicated is opened | `no_more_channels_are_opened_than_the_card_indicates` and others |
| M833 | a number above 3 is not refused | `four_channels_or_fewer_leave_only_the_numbers_of_table_2` |
| M834 | five channels are held to Table 2 | the same test |
| M835 | a channel already open counts as a new one | `no_more_channels_are_opened_than_the_card_indicates` and another |
| M836 | "no logical channel" is no limit | `a_card_with_no_logical_channel_opens_none` |
| M837 | "eight or more" is eight | `four_channels_or_fewer_leave_only_the_numbers_of_table_2` |
| M838 | assignment by the card is assumed | `manage_channel_keeps_to_the_assignment_the_card_states` |
| M839 | assignment by the interface device is assumed | the same test |
| M840 | SELECT is held to the assignment bit | the same test and another |
| M841 | the smaller number of the two places holds | `two_places_refuse_only_what_neither_allows` |
| M842 | both places must state assignment by the card | the same test |
| M843 | both places must state assignment by the interface device | the same test |
| M844 | `reset` drops the statements | `reset_keeps_what_the_card_states` |
| M845 | no table is no limit | `a_card_with_no_logical_channel_opens_none` |
| M846 | a table only in EF.ATR is ignored | `two_places_refuse_only_what_neither_allows` |
| M847 | a card-assigned open is not held to the number | `no_more_channels_are_opened_than_the_card_indicates` and others |
| M848 | twenty open channels are taken for the card's limit | `a_record_without_statements_refuses_no_opening`, `four_channels_or_fewer_leave_only_the_numbers_of_table_2` |

### The Le of GET RESPONSE

Ids `M410` and `M411`, applied once each to `src/exchange.rs`, `cargo test -p apdu-exchange --test traffic` run, the
file restored from a copy outside the repository.

| Id | Mutation | Caught by |
|---|---|---|
| M410 | the Le of GET RESPONSE is not cut to `max_response` less 2 | `traffic::get_response_asks_for_no_more_than_one_response_can_hold` |
| M411 | GET RESPONSE is sent although a response holds no data byte | `traffic::get_response_is_not_sent_when_a_response_holds_no_data_byte` |

### T=0 card side

`M412` to `M436`, applied once each to `src/t0_card.rs` by a script that checked the edited text occurs (`M434`: both
places it stands), the tests `t0_card`, `e2e` of `piv-applet` or (`M429`) `fuzz` run, the original bytes written back;
every mutation compiled.

| Id | Mutation | Caught by |
|---|---|---|
| M412 | case 4 data is sent at once, without `61xx` | `t0_card::case_4_data_waits_for_get_response_and_the_status_follows_the_last_byte` and others, `e2e::a_tpdu_t0_reader_completes_the_flow` |
| M413 | no Le `00` appended to a case 4S command | `t0_card::case_3_is_acknowledged_and_hands_over_the_data_without_an_le` and others |
| M414 | NULL sent in place of the ACK | `t0_card::case_3_is_acknowledged_and_hands_over_the_data_without_an_le` and others |
| M415 | fewer bytes than Ne are not answered `6Cxx` | `t0_card::case_2_with_fewer_bytes_is_6cxx_and_the_reissue_does_not_run_again` and others |
| M416 | `SW2` of `61xx` is not capped at 256 | `t0_card::case_4_data_waits_for_get_response_and_the_status_follows_the_last_byte` |
| M417 | a new command keeps the held data | `t0_card::another_command_drops_the_held_data` |
| M418 | GET RESPONSE of any CLA fetches | `t0_card::another_command_drops_the_held_data` |
| M419 | P1 P2 of GET RESPONSE not checked | `t0_card::a_get_response_with_p1_p2_is_6a86_and_the_data_stays` |
| M420 | an aborted process sends its data | `t0_card::an_aborted_process_sends_no_data` |
| M421 | nothing is held after a case 4 `9000` without data | `t0_card::a_case_4_command_with_9000_and_no_data_still_takes_a_get_response` and another |
| M422 | `60` accepted as `SW1` | `t0_card::a_refused_event_changes_nothing` |
| M423 | CLA `FF` and INS `6X`, `9X` accepted | `t0_card::cla_ff_and_ins_6x_9x_get_a_status_and_no_ack` |
| M424 | a GET RESPONSE asking too much is served short | `t0_card::get_response_takes_less_with_61xx_and_more_is_6cxx` |
| M425 | NULL sent at any time | `t0_card::null_is_sent_while_the_card_has_the_turn_and_only_then` |
| M426 | the application status after the last byte becomes `9000` | `t0_card::case_4_data_waits_for_get_response_and_the_status_follows_the_last_byte` and others, `e2e::a_tpdu_t0_reader_completes_the_flow` |
| M427 | GET RESPONSE stops for the caller to name its direction | `t0_card::an_application_that_says_61xx_is_asked_for_the_rest` and others, `e2e::a_tpdu_t0_reader_completes_the_flow` |
| M428 | a response APDU of another length serves the held data | `t0_card::a_refused_response_changes_nothing` |
| M429 | no room check on `tx` when data is served | `fuzz::t0_card_survives_arbitrary_events_and_buffers` |
| M430 | a reissue of any `P3` gets the data held for `6Cxx` | `t0_card::only_the_same_header_with_p3_sw2_is_a_reissue` |
| M431 | dropping held bytes is not recorded | `t0_card::after_a_drop_get_response_does_not_reach_the_application_until_a_command_has`, `e2e::a_dropped_part_of_an_object_is_never_replaced_by_the_next_one` |
| M432 | GET RESPONSE after a drop reaches the application | the same two tests and `t0_card::a_fixed_get_response_class_other_than_the_commands_fetches_nothing` |
| M433 | a drop by CLA `FF` or INS `6X`, `9X` is forgotten | `t0_card::after_a_drop_get_response_does_not_reach_the_application_until_a_command_has`, `e2e::a_dropped_part_of_an_object_is_never_replaced_by_the_next_one` |
| M434 | a command that reaches the application does not end the refusal | `t0_card::after_a_drop_get_response_does_not_reach_the_application_until_a_command_has` |
| M435 | a drop by a header the application classifies is forgotten | `t0_card::after_a_drop_get_response_does_not_reach_the_application_until_a_command_has` |
| M436 | `61xx` announces at most 128 bytes, so the reader sends more GET RESPONSE TPDUs | `e2e::a_tpdu_t0_reader_completes_the_flow` and others |

### PPS card side

Ids `M560` to `M577`, `M610`, `M611`, `M613`, `M618` and `M619`, each applied once to `src/pps_card.rs` by a script that checked the replaced text occurs once, run with
`cargo test -p apdu-exchange --test pps_card --no-fail-fast` (`M577` with `-p piv-applet --test e2e`), and the original bytes written back; every
mutation compiled.

| Id | Mutation | Caught by |
|---|---|---|
| M560 | specific mode ignored | `pps_card::a_card_in_specific_mode_has_no_pps_exchange` |
| M561 | specific mode starts the first offered protocol, not that of `TA2` | the same test |
| M562 | bit 8 of `PPS0` not judged on arrival | `pps_card::an_erroneous_request_is_not_answered_and_the_card_stays_silent` |
| M563 | `PPS3` not counted in the request's length | `pps_card::pps2_is_echoed_only_when_it_is_the_cards_spu_byte_and_pps3_never` |
| M564 | T=15 accepted when the Answer-to-Reset indicates it | `pps_card::t15_is_not_a_protocol_to_accept` |
| M565 | a type not offered accepted | `pps_card::the_host_and_the_card_agree_on_every_request` and the erroneous-request test |
| M566 | `F` not bounded | `pps_card::the_host_and_the_card_agree_on_every_request` |
| M567 | `D` not bounded | the same test and `pps1_in_range_is_echoed_and_one_beyond_is_left_out` |
| M568 | any non-zero `PPS2` echoed | `pps_card::pps2_is_echoed_only_when_it_is_the_cards_spu_byte_and_pps3_never` |
| M569 | a `00` `PPS2` echoed | the same test |
| M570 | `PPS3` echoed | the same test |
| M571 | a short buffer consumes the character | `pps_card::a_short_transmit_buffer_is_refused_and_the_last_character_can_be_given_again` |
| M572 | a character in error is ignored | `pps_card::a_broken_character_or_a_stalled_request_is_not_answered` |
| M573 | a time-out before any character mutes the card | the same test |
| M574 | silence does not persist | `pps_card::an_erroneous_request_is_not_answered_and_the_card_stays_silent` |
| M575 | a reserved `TA1` read as the defaults | `pps_card::a_reserved_ta1_acknowledges_no_pps1` |
| M576 | the exchange stays open after the response | `pps_card::a_short_transmit_buffer_is_refused_and_the_last_character_can_be_given_again` |
| M577 | `PPS1` never echoed | `e2e::a_reader_without_its_own_pps_negotiates_with_the_card_and_completes_the_flow` |
| M610 | a first character in error mutes the card | `pps_card::a_first_character_in_error_goes_to_the_protocol` |
| M611 | every character in error goes to the protocol | `pps_card::a_broken_character_or_a_stalled_request_is_not_answered` |
| M613 | specific mode starts T=15 | `pps_card::a_ta2_naming_t15_starts_the_first_offered_protocol` |
| M618 | the SPU byte is the last `TB` of any group | `pps_card::the_spu_byte_is_the_first_tb_for_t15` |
| M619 | the SPU byte is the first `TB` of any group | the same test |

### ENVELOPE on the T=0 card side

`M500` to `M525`, applied once each to `src/t0_card.rs` by a script that checked the edited text occurs once, the tests
`t0_card` and `fuzz` of this crate and `e2e` of `piv-applet` run, the original bytes written back; every mutation compiled.

| Id | Mutation | Caught by |
|---|---|---|
| M500 | ENVELOPE is handed to the application like any command | `t0_card::an_envelope_string_is_collected_and_the_command_in_it_is_handed_over` and others, `e2e::extended_commands_reach_the_applet_over_a_t0_reader_by_envelope`, `fuzz` |
| M501 | each segment restarts the string | the same, and `fuzz` |
| M502 | a string not yet whole is answered `6100` | the collecting test and others, the `e2e` test |
| M503 | a string of `7 + Nc` bytes is not taken as whole | the collecting test and others, the `e2e` test |
| M504 | a string of `9 + Nc` bytes is not taken as whole | `t0_card::the_le_of_an_enveloped_command_is_the_strings_or_the_cards` and another |
| M505 | the 5th byte of the string is not checked | `t0_card::an_envelope_that_cannot_be_a_command_is_refused_and_forgotten`, `another_header_breaks_an_envelope_string_off` |
| M506 | an Lc of `0000` is accepted | `t0_card::an_envelope_that_cannot_be_a_command_is_refused_and_forgotten` |
| M507 | a string past `9 + Nc` is not refused | the same |
| M508 | the buffer is not checked against `9 + Nc` | `t0_card::an_envelope_that_does_not_fit_the_command_buffer_gets_6700` |
| M509 | no room check before the ACK | the same |
| M510 | an empty ENVELOPE is acknowledged | `t0_card::an_envelope_that_cannot_be_a_command_is_refused_and_forgotten`, `fuzz` |
| M511 | P1 P2 of ENVELOPE not checked | `t0_card::an_envelope_that_cannot_be_a_command_is_refused_and_forgotten` |
| M512 | a segment of another CLA continues the string | the same |
| M513 | another header keeps the string (survived until the test answered it with response data) | `t0_card::another_header_breaks_an_envelope_string_off` |
| M514 | a broken-off string is not recorded as a drop | the same |
| M515 | the Le `0000` is not appended | `t0_card::the_le_of_an_enveloped_command_is_the_strings_or_the_cards` and others, the `e2e` test |
| M516 | `Outgoing` for a string appends no Le | `t0_card::the_le_of_an_enveloped_command_is_the_strings_or_the_cards` |
| M517 | the appended Le bytes are not cleared | the same, the `e2e` test |
| M518 | an enveloped command does not end the refusal of GET RESPONSE | `t0_card::the_first_envelope_drops_held_data_and_the_command_ends_the_refusal` |
| M519 | no GET RESPONSE is awaited after an enveloped case 4 command | `t0_card::the_response_of_an_enveloped_command_waits_for_get_response` and another |
| M520 | a status that ends the string keeps it (survived until the test began a new string after it) | `t0_card::an_envelope_that_cannot_be_a_command_is_refused_and_forgotten` |
| M521 | a shrunken buffer panics instead of an error | `t0_card::an_enveloped_command_takes_null_and_refuse_and_errors_change_nothing`, `fuzz` |
| M522 | the first ENVELOPE keeps the held data | `t0_card::the_first_envelope_drops_held_data_and_the_command_ends_the_refusal` |
| M523 | the header of the string says `P3 = 01` | the collecting test and another |
| M524 | no NULL while a string waits for its direction | `t0_card::an_enveloped_command_takes_null_and_refuse_and_errors_change_nothing` |
| M525 | `C3` is collected too | `t0_card::an_envelope_c3_reaches_the_application_as_any_command` and another |

`M526` to `M528`, applied once each to `src/exchange.rs` by a script that checked the edited text occurs once, `cargo test -p
apdu-exchange` run, the original bytes written back; every mutation compiled.

| Id | Mutation | Caught by |
|---|---|---|
| M526 | a segment may end exactly before the Le | `traffic::no_envelope_segment_ends_exactly_before_the_le`, `t0_card::both_hosts_at_the_segment_boundary_run_the_command_once_and_whole` |
| M527 | the last segment is lengthened without an Le too | `traffic::no_envelope_segment_ends_exactly_before_the_le` |
| M528 | the last segment is lengthened when it holds 1 byte, not 2 | the two tests of `M526` |

`M620` to `M630`, applied once each to `src/exchange.rs` (`M620` to `M622`) or `src/t0_card.rs` by a script that checked
the edited text occurs once, `cargo test -p apdu-exchange -p piv-applet` run, the original bytes written back; every
mutation compiled.

| Id | Mutation | Caught by |
|---|---|---|
| M620 | the shrink loop may leave the two Le bytes as the last segment | `t0_card::a_small_command_limit_sends_the_command_whole_or_not_at_all` |
| M621 | a segment may end before the Le when it is short | the same |
| M622 | an Le is not refused on a transport of one byte per segment | the same, `split::small_limits_refuse_nothing_a_split_could_send` |
| M623 | the empty ENVELOPE after a whole string is any header | `t0_card::an_empty_envelope_after_a_whole_string_repeats_the_status_and_keeps_the_response` |
| M624 | its CLA is not compared | the same |
| M625 | another header does not end the wait for it | the same |
| M626 | a refused string is not remembered | the same |
| M627 | an answered string is not remembered | the same |
| M628 | a command that did not come by ENVELOPE is remembered too | the same |
| M629 | a string broken off by its own ENVELOPE is not recorded as a drop | `t0_card::a_string_broken_off_by_its_own_envelope_refuses_get_response` |
| M630 | a string broken off by its bytes is not recorded as a drop | the same |

`M529` to `M535`, applied once each to `src/exchange.rs` or (`M535`) `src/t0_driver.rs` by a script that checked the edited
text occurs once, the tests of this crate and of `piv-applet` run, the original bytes written back; every mutation
compiled. Before the fix, `t0_card::a_6cxx_to_an_enveloped_command_sends_the_whole_string_again` failed with `6700`
(Nc = 300) and `69 85` (Nc = 503).

| Id | Mutation | Caught by |
|---|---|---|
| M529 | no resend after `6Cxx` to an ENVELOPE string | `t0_card::a_6cxx_to_an_enveloped_command_sends_the_whole_string_again`, two `traffic` tests, `robust` |
| M530 | the string is sent again with the old Le | the first and the two `traffic` tests |
| M531 | a second `6Cxx` is returned, not an error | `t0_card` and `traffic::a_second_6cxx_after_an_envelope_string_is_an_error_and_a_middle_one_is_not_resent` |
| M532 | a `6Cxx` to an earlier segment is resent too | `traffic::a_second_6cxx_after_an_envelope_string_is_an_error_and_a_middle_one_is_not_resent` |
| M533 | `WrongLe::Report` is ignored for a string | `t0_card::a_6cxx_to_an_enveloped_command_sends_the_whole_string_again` |
| M534 | a stopped string is handled as an answered command | `channels::an_envelope_string_that_stops_early_records_nothing` |
| M535 | the driver sends the last ENVELOPE again after `6Cxx` | `t0_card::the_driver_returns_a_6cxx_to_an_enveloped_command_unsent` |

### Card session

Applied one at a time to `src/card_session.rs`, each running `apdu-exchange`'s `card_session`, `ccid-usb`'s `card_session` and `piv-applet`'s `e2e`, then restored. All compiled and failed at least one test.

| Id | Mutation | Caught by |
|---|---|---|
| M740 | a reset keeps what the session before left | `card_session::an_answer_to_reset_the_session_cannot_serve_leaves_it_inactive`, `card_session::specific_mode_with_implicit_values_says_so` and 2 more |
| M741 | a warm reset is taken before any cold one | `card_session::before_a_cold_reset_nothing_is_taken` |
| M742 | `deactivate` keeps the protocol state | `card_session::an_answer_to_reset_the_session_cannot_serve_leaves_it_inactive`, `card_session::before_a_cold_reset_nothing_is_taken` |
| M743 | an ATR offering another protocol is taken | `card_session::an_answer_to_reset_the_session_cannot_serve_leaves_it_inactive` |
| M744 | `TA2` naming another protocol is taken | `card_session::an_answer_to_reset_the_session_cannot_serve_leaves_it_inactive` |
| M745 | implicit values are not reported | `card_session::specific_mode_with_implicit_values_says_so` |
| M746 | specific mode keeps the default values | `card_session::specific_mode_changes_speed_after_the_answer_to_reset`, `ccid-usb card_session::a_warm_reset_into_specific_mode_changes_speed_without_pps` |
| M747 | `speed()` does not follow the ATR | `card_session::specific_mode_changes_speed_after_the_answer_to_reset`, `card_session::specific_mode_with_implicit_values_says_so` |
| M748 | no change of speed after the PPS response | `card_session::a_pps_is_answered_and_the_speed_changes_after_the_response`, `ccid-usb card_session::a_warm_reset_starts_a_new_session` and 2 more |
| M749 | a change of speed told when nothing changes | `card_session::an_erroneous_pps_leaves_the_card_mute_until_a_reset`, `card_session::a_pps_without_pps1_changes_no_speed` |
| M750 | PPS starts T=0 whatever it agreed | `card_session::a_pps_without_pps1_changes_no_speed`, `card_session::a_reset_drops_everything_the_session_before_left` and 5 more |
| M751 | the first T=0 character is lost | `card_session::a_short_transmit_buffer_is_refused_and_changes_nothing`, `card_session::the_first_character_of_t0_is_the_class_byte` and 11 more |
| M752 | the first T=1 character is lost | `card_session::a_command_that_did_not_fit_can_end_again_in_a_larger_buffer`, `card_session::a_damaged_first_character_is_answered_when_the_block_has_ended` and 15 more |
| M753 | the PPS result is not kept | `card_session::a_pps_is_answered_and_the_speed_changes_after_the_response` |
| M754 | chain turns are lost on a new T=1 card | `card_session::chain_turns_hold_from_the_first_block_and_over_resets` |
| M755 | the epilogue is always one byte | `card_session::a_t1_block_is_assembled_from_its_characters`, `e2e::a_tpdu_t1_reader_completes_the_flow_with_ifsc_32_and_254_and_with_crc` |
| M756 | a block with a damaged character is taken as received | `card_session::a_damaged_first_character_is_answered_when_the_block_has_ended` |
| M757 | a damaged `LEN` is believed | `card_session::a_damaged_len_waits_for_the_time_out` |
| M758 | silence with no block is a damaged block | `card_session::a_block_that_stops_is_ended_by_the_time_out_and_silence_is_not` |
| M759 | a block is not cleared once given | `card_session::an_abort_of_the_card_is_asked_through_the_session`, `card_session::a_damaged_len_waits_for_the_time_out` and 12 more |
| M760 | a refused block keeps its last character | `card_session::a_command_that_did_not_fit_can_end_again_in_a_larger_buffer` |
| M761 | T=0 ignores an unrecovered character | `card_session::an_unrecovered_character_mutes_a_t0_card` |
| M762 | a reset keeps a partial block | `card_session::a_reset_drops_everything_the_session_before_left` |
| M763 | a short transmit buffer is not refused | `card_session::a_short_transmit_buffer_is_refused_and_changes_nothing` |
| M764 | the T=1 parameters of the ATR are ignored | `card_session::a_t1_block_is_assembled_from_its_characters`, `card_session::the_waiting_times_follow_the_answer_to_reset_and_the_speed` and 6 more |
| M765 | a reserved `TA1` in force is read as the default | `card_session::reserved_t1_bytes_and_a_reserved_ta1_in_force_are_refused` |
| M766 | `WT` counts with the F in force | `card_session::the_waiting_times_follow_the_answer_to_reset_and_the_speed` |
| M767 | `R` of the guard time ignores T=15 | `card_session::the_guard_time_ratio_is_ta1s_when_t15_is_indicated` |
| M768 | `N` is left out of the T=1 timing | `card_session::the_guard_time_ratio_is_ta1s_when_t15_is_indicated` |
| M769 | a mute card listens again | `card_session::an_unrecovered_character_mutes_a_t0_card`, `card_session::an_erroneous_pps_leaves_the_card_mute_until_a_reset` |
| M770 | chain turns set in mid session are not passed on | `card_session::chain_turns_set_in_mid_session_reach_the_card` |
| M771 | a dropped command is not reported | `card_session::a_resynchronisation_reports_the_dropped_command` |
| M772 | an aborted response chain is not reported | `card_session::an_aborted_response_chain_is_reported` |

### T=1 failure counting and WTX 00

Ids `M804` and `M805`, applied once each to `src/t1.rs` (the edit is printed first), `cargo clean -p apdu-exchange`, `cargo test -p apdu-exchange --test t1_engine` run, the file restored from a copy outside the
repository and compared with `diff`.

| Id | Mutation | Caught by |
|---|---|---|
| M804 | an R(N(R) = N(S)) from the card does not count toward the limit of three (`self.failures += 1` removed in `on_r`) | `t1_engine::the_third_r_n_r_equal_to_our_ns_in_a_row_makes_s_resynch_request` |
| M805 | a WTX multiplier of `00` is raised to 1 in the S(WTX) answer (`inf[0]` to `inf[0].max(1)`) | `t1_engine::a_wtx_multiplier_of_00_is_answered_with_00_and_a_wait_of_zero` |
| M849 | a PC/SC connection says the reader resolves (`src/pcsc.rs` `CAPABILITIES` to `with_reader_resolves(true)`) | `traffic::a_pcsc_connection_leaves_61xx_and_6cxx_to_the_host` |
| M850 | the card side takes a GET RESPONSE only for all it holds (`serve` in `src/t0_card.rs`, `n > left` to `n != left`) | `t0_card::case_2_with_more_than_ne_bytes_sends_ne_and_61xx` and others |

## The `pcsc` feature

Off by default. It adds `apdu_exchange::pcsc`, which implements `Transmit` for the card connections and transactions of
[pcsckit](https://github.com/b1tninja-labs/pcsckit) re-exports its common types (keypad PIN verify included) and the whole crate as `apdu_exchange::pcsc::pcsckit`. It needs
`std` and supports Windows and Linux (building needs `libpcsclite-dev` on Debian).

Dropping a `Card` **resets the card**; `disconnect` chooses otherwise. Hold a `transaction` around commands that
depend on each other.

The card tests need a running service and a card, so they are ignored by default:

```sh
CARDKIT_PCSC_READER="Virtual PCD 00 00" cargo test -p apdu-exchange --features pcsc --test pcsc_card -- --ignored --test-threads=1
```

`CARDKIT_PCSC_TEST_PIN` adds the test that verifies a PIN; set it only for a test card. It sends the PIN only when no
try has been used (3 tries, or `CARDKIT_PCSC_TEST_TRIES`). `CARDKIT_PCSC_NO_KEYPAD=1` adds the test for a reader
without a keypad.
