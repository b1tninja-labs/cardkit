# ccid-usb

The direct-USB transport of the layer map: it runs the command and response protocol of the USB *Smart Card CCID
Specification* Rev 1.1 (22 April 2005), cited `CCID 1.1 §x.y`, over a bulk pipe the caller supplies, and implements
`apdu_exchange::Transmit`, so `apdu_exchange::exchange` can drive a CCID reader without PC/SC. `#![no_std]`, no
allocation (every buffer is the caller's), no I/O of its own, `unsafe` forbidden by the workspace lint table. The
status of every obligation is in `ROADMAP.md`.

A real backend (rusb, nusb, WinUSB) is a later, separate crate: it implements `UsbBulk` for one claimed interface and
nothing here changes.

## Dependencies

Path dependencies on cardkit crates only, and nothing else:

- [`proto`](PROTO.md): the message codec, a module of this crate. Every Bulk-OUT message is built with `Command::encode_into`, every Bulk-IN message
  parsed with `Response::parse`; the status bytes are read with `outcome`; the ABORT setup packet comes from
  `abort_request_setup`. This crate adds the protocol around the codec (sequence numbers, echo checks, time
  extension, chaining), not another codec.
- `usb-descriptors`: `Configuration`, `classify` (CCID against ICCD), `CcidDescriptor` and its `validate`.
- `apdu-exchange`: the `Transmit` trait and `Capabilities`, which this crate implements and derives, the T=1 engine
  `T1Reader` drives, the T=0 driver `T0Reader` feeds and the PPS exchange of `Reader::negotiate_pps`.
- `apdu-core`: `Atr`, which `power_on_atr` parses the answer to `IccPowerOn` with (ISO/IEC 7816-3:2006 §8). It was
  a dev dependency (the `Command` the end-to-end tests give to `exchange`) and is already in the graph through
  `apdu-exchange`.

## Public API (names)

- Pipe: `UsbBulk` (`type Error`, `bulk_out`, `bulk_in`); optional `UsbInterrupt` (`interrupt_in`) and `UsbControl`
  (`control_out_no_data`).
- Descriptor: `ReaderInfo` (`from_configuration`, `from_configuration_lenient`, `max_data_per_message`,
  `capabilities`; fields `interface_number`, `alternate_setting`, `bulk_out`, `bulk_in`, `interrupt_in`,
  `max_slot_index`, `features`, `level`, `max_message_length`, `protocols`, `max_busy_slots`, `default_clock_khz`,
  `max_clock_khz`, `max_data_rate_bps`), `EndpointInfo`
  (`address`, `max_packet_size`), `ApduLevel` (`Short`, `Extended`).
- Reader: `Reader` (`new`, `from_configuration`, `info`, `slot`, `set_slot`, `next_seq`, `max_time_extensions`,
  `set_max_time_extensions`, `usb`, `into_usb`, `capabilities`, `power_on`, `power_off`, `power_on_atr`, `slot_status`, `mechanical`, `secure`; `Transmit`;
  with `UsbControl` `abort`; with `UsbInterrupt` `read_interrupt`, `poll_slots`; `slot_states`, `get_parameters`,
  `reset_parameters`, `set_parameters`, `escape`, `icc_clock`, `t0_apdu`, `set_data_rate_and_clock_frequency`),
  queue: `submit`, `submit_secure`, `poll_response`, `busy_slots`, `is_busy`; `Completed` (`slot`, `len`);
  `SlotReport` (`icc_status`, `clock_status`), `DataRateAndClock` (`clock_khz`, `data_rate_bps`),
  `SlotTracker` (`new`, `slot_count`, `present`, `overcurrent`, `clear_overcurrent`, `apply`), `SlotEvent`
  (`SlotChange`, `HardwareError`), `ChangedSlots` (`changed`, `present`, `iter`), `DEFAULT_MAX_TIME_EXTENSIONS`.
- ICCD: `ReaderInfo::from_iccd_bulk_configuration`, `IccdReader` (`new`, `info`, `usb`, `set_max_time_extensions`, `power_on`,
  `power_off`; `Transmit`); `UsbClassControl` (`class_out`, `class_in`, `wait_ms`), `IccdControlInfo`, `IccdVersion`,
  `IccdControl` (`new`, `info`, `usb`, `set_max_polls`, `power_on`, `power_off`, `slot_status`; `Transmit`), `IccdSlotStatus`,
  `IccdError<E>`, `DEFAULT_MAX_POLLS`; `IccdReader::poll_presence` (with `UsbInterrupt`), `IccdControl::poll_presence` (with
  `UsbClassInterrupt`, `class_interrupt_in`), `IccdPresence` (`present`, `changed`). `Reader` itself still refuses ICCD.
- TPDU T=1: `ReaderInfo::from_tpdu_configuration` (and the field `max_ifsd`), `ApduLevel::Tpdu`, `T1Reader` (`new`,
  `ifsd_offer`, `info`, `into_reader`; `Transmit`); errors `TpduLevel`, `T1`, `WarmResetRequired`, and in `SetupError`
  `NotTpduLevel`, `T1NotSupported`, `T1`, `BlockTooSmall`.
- TPDU T=0, PPS, PIN entry: `T0Reader` (`new`, `with_envelope_buffer`, `info`, `into_reader`; `Transmit`),
  `Reader::negotiate_pps`, `negotiate_pps_within` and `PpsOutcome`, `set_parameters_from_atr_within`, `T1Reader::secure`; errors `CommandApdu`, `T0`, `T0Response`, `Pps`,
  `PinOperationUnsupported`, `SetupError::T0NotSupported`, `AtrParametersError::ProtocolNotOfferedByCard`.
- Errors: `SetupError` (`Descriptor`, `NoCcidInterface`, `IccdInterface`, `NoIccdInterface`, `NoClassDescriptor`, `EndpointCount`,
  `MissingBulkOut`, `MissingBulkIn`, `InvalidDescriptor`, `UnsupportedExchangeLevel`, `MaxMessageLengthTooSmall`,
  `SlotOutOfRange`), `Error<E>` (`Transport`, `TransportLength`, `ZeroLengthTransfer`, `Interrupted`, `Frame`,
  `Encode`, `BufferTooSmall`, `SlotMismatch`, `SeqMismatch`, `UnexpectedMessage`, `CommandFailed`,
  `ReservedCommandStatus`, `TimeExtensionLimit`, `CommandTooLarge`, `ResponseTooLarge`, `UnexpectedChain`,
  `EmptyChainBlock`, `AbortNotAcknowledged`, `ParametersRefused`, `ListNotAdvertised`, `ListLength`,
  `AtrNotParsed`, `SlotOutOfRange`, `SlotBusy`, `TooManyBusySlots`, `CommandsPending`, `NothingPending`,
  `NotPending`).

```rust,ignore
let info = ReaderInfo::from_configuration(&config_descriptor_bytes)?;   // before opening the device
let backend = MyBackend::open(info.interface_number, info.bulk_out.address, info.bulk_in.address);
let mut scratch = [0u8; 271];                                           // dwMaxCCIDMessageLength
let mut reader = Reader::new(backend, info, &mut scratch);
let mut atr = [0u8; 33];
let n = reader.power_on(PowerSelect::Automatic, &mut atr)?;
let reply = apdu_exchange::exchange(&mut reader, &command, &Policy::DEFAULT, buffers, &mut out)?;
```

## The `UsbBulk` contract

One call is one USB transfer; the implementor owns `wMaxPacketSize`. On the way in a transfer ends at the first
packet shorter than `wMaxPacketSize`, and a zero-length packet is a short packet. A CCID reader must follow a Bulk-IN
message whose length is a multiple of `wMaxPacketSize` with a ZLP (CCID 1.1 §3.1.3); the implementor should consume
that ZLP and return the message bytes only. A lone ZLP handed over as a length-0 transfer is skipped once before a
message and is `Error::ZeroLengthTransfer` the second time. A transfer that ends before `10 + dwLength` bytes is an
"interrupted" response, which CCID 1.1 §6.2.7 says the host reads as a failed command with `CMD_ABORTED`; it is
`Error::Interrupted`. Neither CCID 1.1 nor USB 2.0 §5.8.3 asks for a ZLP after a Bulk-OUT message; that is the backend's decision.
`bulk_in` must not write past its buffer; overflow is the backend's own error. Any `Err(Self::Error)` is carried out
through `Error::Transport` unchanged.

## What the reader does

- **Sequence numbers.** `bSeq` starts at 0, increments per command (every chained `XfrBlock` and the ABORT are
  commands) and wraps from FFh to 00h. The slot is 0 until `set_slot`.
- **Echo check.** Every Bulk-IN message must carry the command's `bSlot` (`SlotMismatch`), `bSeq` (`SeqMismatch`) and
  the response type of CCID 1.1 Table 6.1-1 (`UnexpectedMessage`). The slot is checked first.
- **Status.** `bmCommandStatus` 0 is the answer; 1 is `CommandFailed { status, error, kind }` with the raw `bError`
  kept and read through `proto::ErrorKind`; 3 is `ReservedCommandStatus`; 2 is a time extension.
- **Time extension.** Not an error and not an answer: the next Bulk-IN message for the same command is read
  (CCID 1.1 §3.1.3). At most `max_time_extensions` (default 32; this crate's bound) per command, then
  `TimeExtensionLimit`.
- **Exchange level.** `Reader` exchanges APDUs at the short and extended APDU levels. `from_configuration` refuses a
  TPDU or character level reader with `UnsupportedExchangeLevel`, and an ICCD interface with `IccdInterface`. At both APDU levels `reader_resolves` is
  false: a reader may follow `61xx` itself (CCID 1.1 §7.3) but passes a T=1 card's on (ISO/IEC 7816-3:2006 §12.3.5).
- **TPDU level, T=1.** `ReaderInfo::from_tpdu_configuration` reads such a reader; power the card on with `Reader`, then
  wrap it in `T1Reader::new(reader, params)` (`Params::from_atr`), which implements `Transmit` with
  `apdu_exchange::t1::T1Engine` (CCID 1.1 §3.2.1, §7.4). `reader_resolves` is false there, and `Reader::transmit` /
  `secure` / `submit` answer `TpduLevel`.
- **TPDU level, T=0.** `T0Reader::new(reader, T0Options::DEFAULT)` maps each APDU onto command TPDUs (CCID 1.1
  §3.2.1) with `apdu_exchange::t0_driver`, which follows `61xx` and `6Cxx` itself, so `reader_resolves` is true.
  More than 255 data bytes go by ENVELOPE and need `with_envelope_buffer`.
- **PPS.** After `power_on`, `Reader::negotiate_pps(&atr, protocol, fi_di)` performs the exchange when the TPDU reader
  declares neither 00000040h nor 00000080h, then `SetParameters`. On `PpsOutcome::NotNeeded`, or a reader with
  00000080h, use `set_parameters_from_atr`; on a reader where the PPS is the host's it sends `Fd`, `Dd` to a card in
  negotiable mode, and it must not be called after `PpsOutcome::Negotiated`. A refused `SetParameters` after an
  accepted PPS deactivates the card too. A failed exchange deactivates the card (ISO/IEC 7816-3:2006 §9.1). `TA1`
  is proposed if the reader has a clock and data rate that run it, else the fastest permitted pair below it that does
  (§9.2); on `PpsOutcome::BeyondReader` use `set_parameters_from_atr`. Neither names a pair the reader cannot run
  (`negotiate_pps_within` and `set_parameters_from_atr_within` take the reader's lists); a specific mode card beyond
  the reader gives `AtrParametersOutcome::BeyondReader`. A `T0Reader` also
  deactivates a card that goes mute (§6.4).
- **PIN entry, T=1.** `T1Reader::secure(&PinOperation, out)` sends verification or modification, fills
  `bTeoPrologue` from the session, and continues with 06h and 05h (CCID 1.1 §6.1.11).
- **Chaining (extended level).** A command larger than one message (`dwMaxCCIDMessageLength` minus 10, or the scratch
  buffer minus 10 if that is smaller) is sent as `XfrBlock`s with `wLevelParameter` 0001h, 0003h, ..., 0002h; the
  reader answers each but the last with `bChainParameter` 10h. A response in several `DataBlock`s (01h, 03h, ..., 02h)
  is joined by sending an empty `XfrBlock` with 0010h after each but the last. Below extended level a command larger
  than one message is `CommandTooLarge`.
- **ABORT** (with `UsbControl`): the class request, then `PC_to_RDR_Abort` with the same slot and a fresh `bSeq`, then
  Bulk-IN is read until the matching `SlotStatus`, discarding up to four other messages (CCID 1.1 §5.3.1). A response the reader cut short ("interrupted",
  §6.2.7) while the abort is pending is discarded like any other, not reported.

- **Secure and Mechanical.** `secure(operation, out)` sends the whole `abPINOperationDataStructure` (build it with
  `proto::PinOperation::encode_into`) as `abData` of `PC_to_RDR_Secure`, chained like an `XfrBlock` at extended
  level (CCID 1.1 §6.1.11: 0001h, 0003h, ..., 0002h, and 0010h for a response in several blocks). `bPINSupport` is not
  checked: a reader without a pad answers "Command Not Supported". `mechanical(function)` sends `PC_to_RDR_Mechanical`.
- **Queued commands.** `submit(slot, apdu)` sends one `XfrBlock` and returns; `poll_response(out)` reads Bulk-IN until
  some queued command is answered and names its slot. The host enforces what CCID 1.1 §3.1.3 puts on it: one command
  per slot, at most `bMaxCCIDBusySlots` slots busy. Every other command, `Transmit` included, returns
  `CommandsPending` while one is queued, because the next Bulk-IN message could belong to the queued command; an
  ABORT is refused the same way when another slot is busy. A queued command is never chained.

## Deviations from the layer map (`docs/design/layers.md`) and from the brief

1. **Extended level `max_command` is 65 544, not `dwMaxCCIDMessageLength - 10`.** Chaining is implemented, so the
   limit of one message does not bound the command at that level. At short level `max_command` is
   `min(261, dwMaxCCIDMessageLength - 10)` as the brief says, and `max_response` is `min(258, ...)`.
2. **`ReaderInfo` is separate from `Reader`.** The descriptor is parsed before the backend exists, because a backend
   needs the interface number and the endpoint addresses to open the device. `Reader::from_configuration` is the
   one-step form; it drops the backend if the descriptor is refused.
3. **One scratch buffer.** A command is sent before its answer is read, so one caller-supplied buffer holds both;
   it should be at least `dwMaxCCIDMessageLength` bytes.
4. **`UsbControl` and `UsbInterrupt` are separate traits**, not defaulted methods on `UsbBulk`, because a default
   method cannot construct the backend's own error type.
5. **The descriptor is judged strictly by default.** The first finding of `CcidDescriptor::validate` is
   `SetupError::InvalidDescriptor`; `from_configuration_lenient` skips that check (the structural checks stay),
   because the `usb-descriptors` crate itself notes that real readers break several rules.
6. **Sections.** The brief placed the bulk sequence in "§3", the class requests in "§4" and the exchange levels in
   "§7"; in the corpus text they are §3.1.3, §5.3.1 and §3.2.2 / §5.1 / §7.3, and those are what the doc comments
   cite.
7. **Slot state is tracked from the Interrupt-IN pipe.** `read_interrupt` returns the parsed `proto::Interrupt`;
   `poll_slots` reads one message and folds it into `Reader::slot_states()`. All slots start empty (CCID 1.1 §6.3.1),
   a `NotifySlotChange` sets each slot to its reported state and lists the slots whose changed bit is set, and a
   `HardwareError` with the overcurrent bit marks its slot until the card changes or `power_on` succeeds (the mark is
   this crate's reading of §6.3.2; the spec gives the host no rule). Nothing polls by itself: the caller decides when
   to call `poll_slots`, and `SlotTracker` needs no pipe.
8. **A refused `SetParameters` is `Error::ParametersRefused`**, not `CommandFailed`, when the reader attaches its
   unchanged settings (CCID 1.1 §6.2.3). A `CommandFailed` from `set_parameters` now means the reader sent no structure.
9. **`GET_CLOCK_FREQUENCIES` and `GET_DATA_RATES` need a third pipe**, `UsbControlIn` (a control-IN data stage), beside
   `UsbControl` (no data stage): `clock_frequencies_khz` and `data_rates_bps` exist only with it.

## Corrections from ISO/IEC 7816

Read: ISO/IEC 7816-3:2006 (§10.3.3, §10.3.4, §12.1.3, §12.2, §12.3) and ISO/IEC 7816-4:2005 (§5.1.3, §7.6.1).

1. **`6Cxx` / `61xx` duty: CONFIRMED for T=0, SILENT beyond it.** 7816-3:2006 §12.2.3 (case 2S.3), §12.2.6
   (2E.2 b) and §12.2.5 (4S.3) define the T=0 mapping in which the card's `6Cxx` is answered by resending the command
   with P3 = SW2 and `61xx` by GET RESPONSE, so the response APDU does not carry them; CCID 1.1 §3.2.2 gives that
   transport to the reader and §7.3 shows it for case 2 and case 4. Where the reader did resolve a status the host
   sees `9000` and sends nothing more, but some still reach the host at an APDU level: a `6Cxx` as the first answer of
   a case 4 command is passed on unchanged (§12.2.5 case 4S.1, §12.2.8 4E.1 a), and so is the status of the reader's
   GET RESPONSE after a `61xx` (§12.2.5 case 4S.3); cases 1 and 3 have no rule; and for T=1 the APDU is carried
   unchanged (§12.3.3, §12.3.5) with no CCID sequence showing the reader resolving. 7816-4:2005 §5.1.3 says only that
   the host may re-issue. `reader_resolves` is therefore false at both APDU levels and the host does the resending
   (see the `apdu-exchange` README on the case 4S.3 `6Cxx`, which it cannot tell apart).
2. **ABORT reported a partial response as an error (corrected).** CCID 1.1 §5.3.1 has the reader finish or cut short a
   response in flight after the ABORT request and makes the host discard responses until the matching `SlotStatus`;
   `abort` returned `Error::Interrupted` for a cut-short message. Test:
   `commands::an_interrupted_partial_response_during_an_abort_is_discarded` (failed before the fix). Public API unchanged.

## Test vectors

CCID 1.1 contains no hex dump of any message, so every byte string in `tests/` is `constructed`: assembled by hand from
the layout tables of §6.1 and §6.2 and labelled so in a comment. Many are written twice, once as a literal string and
once with the `proto` encoder, so a wrong offset shared by encoder and implementation cannot hide. The
descriptor vectors are copies of `crates/usb-descriptors/tests/common` (constructed; the vendor and product IDs are
placeholders). Nothing here comes from a real reader.

## Mutation record ("a test that cannot fail is not a test")

Each break below was a one-line edit of `src/`, printed after the edit, followed by `cargo test -p ccid-usb
--no-fail-fast` and a restore from a copy outside the repository, verified with `diff -r`. Each made at least the named
test fail. The ids appear in `ROADMAP.md`.

| Id | Break | First failing tests |
|---|---|---|
| M1 | `bSeq` not incremented | `bseq_increments_per_command_and_wraps_after_ff`, 8 more |
| M2 | slot echo check disabled | `a_response_with_the_wrong_slot_is_refused`, `the_slot_is_checked_before_the_seq` |
| M3 | seq echo check disabled | `a_response_with_the_wrong_seq_is_refused`, `a_time_extension_with_the_wrong_seq_is_still_a_seq_error` |
| M4 | time extension treated as the answer | `a_time_extension_is_followed_by_the_final_answer`, 3 more |
| M5 | maximum message length ignored | `an_apdu_larger_than_the_message_length_minus_ten_is_refused_unsent` |
| M6 | bound `>` became `>=` | `the_time_extension_bound_is_exact` |
| M7, M12 | chain `wLevelParameter` 0001h / 0003h changed | `an_extended_command_larger_than_one_message_goes_out_in_chained_blocks`, 2 more |
| M8, M20 | `reader_resolves` true (extended / short) | `extended_level_capabilities_allow_chaining`; `short_level_capabilities_follow_the_message_length`, 1 more |
| M9 | truncation no longer `Interrupted` | `a_header_cut_short_is_an_interrupted_response`, `a_payload_cut_short_is_an_interrupted_response` |
| M10 | failed status treated as success | `a_failed_status_carries_the_slot_error_code`, 2 more |
| M11, M19 | ZLP skip: second one accepted / first one refused | `two_zero_length_transfers_in_a_row_are_an_error`; `one_stray_zero_length_transfer_before_the_message_is_skipped` |
| M13 | response-wanted `wLevelParameter` 0010h changed | `a_response_in_several_blocks_is_joined` |
| M14 | short `max_command` not limited by message length | `short_level_capabilities_follow_the_message_length` |
| M15, M36 | `validate` finding ignored / lenient always on | `a_descriptor_that_fails_validate_is_refused_unless_lenient` |
| M16 | response size not checked | `a_response_larger_than_the_callers_buffer_is_an_error`, 1 more |
| M17 | ABORT does not consume a `bSeq` | `abort_sends_the_control_request_then_the_bulk_abort_and_waits_for_the_slot_status` |
| M18 | reserved command status | `the_reserved_command_status_is_its_own_error` |
| M21-M23, M25, M26 | chain state machine and below-extended rule | `a_chained_command_block_answered_with_data_is_refused`, `a_response_in_several_blocks_is_joined`, `an_empty_continuing_response_block_is_refused`, `a_continuation_without_a_beginning_is_refused`, `bchainparameter_is_ignored_below_extended_level` |
| M27 | block size not limited by the scratch buffer | `the_block_size_is_also_limited_by_the_scratch_buffer` |
| M28, M29 | ABORT setup slot/seq swapped; matching skipped | `abort_sends_the_control_request_...`, `an_abort_that_is_never_acknowledged_is_an_error` |
| M30-M35 | ICCD, level, endpoints, class descriptor, message length checks | one named test each in `tests/setup.rs` |
| M37 | slot bound `>` became `>=` | `the_slot_must_not_exceed_the_highest_slot_index`, 1 more |
| M46 | ABORT: a cut-short message is an error again | `an_interrupted_partial_response_during_an_abort_is_discarded` |
| M47 | ABORT: a failed `SlotStatus` treated as success | `an_abort_answered_with_a_failure_carries_the_raw_error` |
| M56-M68 | slot tracking (unchanged slots not updated, changed list, overcurrent mark kept / cleared / marked for any code, `power_on` clearing, slot count off by one), `SetParameters` refusal (any command / structure dropped), `T0APDU` bytes swapped, data rate and clock swapped / request returned | `every_slot_starts_empty_and_a_notification_sets_each_to_its_reported_state` (M56), `a_card_replaced_between_messages_is_a_change_although_the_state_is_the_same` (M57), `an_overcurrent_error_marks_the_slot_until_its_card_changes` (M58, M59), `a_hardware_error_without_the_overcurrent_bit_is_reported_but_marks_nothing` (M60), `powering_the_slot_on_again_clears_its_overcurrent_mark` (M61), `a_failed_power_on_keeps_the_overcurrent_mark` (M62), `only_set_parameters_surfaces_the_settings_of_a_failure` (M63), `a_refused_parameter_carries_the_offset_of_the_offending_one` (M64), `t0_apdu_sends_the_change_bits_and_class_bytes_and_reports_the_slot_status` (M65), `set_data_rate_sends_both_values_and_returns_what_the_reader_uses` (M66, M67), 7 tests (M68) |
| M48, M55 | `GetParameters`/`ResetParameters` protocol structure dropped; `ResetParameters` sends `GetParameters` | `get_parameters_returns_the_t1_structure`, 3 more; `reset_parameters_sends_6dh_and_returns_the_defaults`, 1 more |
| M49 | `SetParameters` sends `GetParameters` | `set_parameters_sends_the_structure_and_returns_what_the_reader_reports`, 1 more |
| M50, M53 | Escape size check removed / `>` became `>=` | `an_escape_larger_than_the_message_length_minus_ten_is_refused_unsent` |
| M51, M54 | `IccClock` always restarts / `bClockStatus` dropped | `icc_clock_stops_and_restarts_and_reports_the_clock_state`, 2 more |
| M52 | Escape answer data dropped | `escape_sends_the_bytes_untouched_and_returns_the_answer_untouched`, 2 more |
| M69-M80 | control-IN lists: `bRequest` swapped, `bmRequestType` 21h, `wLength` not times 4, `wIndex` dropped, big endian, count-zero check removed, output / scratch / length / transport-length checks removed, wrong count field used (reader and `ReaderInfo`) | `get_data_rates_sends_request_03h_with_the_interface_and_length` (M69, M72), `get_clock_frequencies_sends_the_class_request_and_decodes_the_dwords` (M70, M71, M73, M77), `a_list_the_descriptor_does_not_advertise_is_not_requested` (M74), `an_output_array_shorter_than_the_announced_count_is_refused_unsent` (M75), `a_data_stage_that_is_not_whole_dwords_is_an_error` (M76), `a_backend_that_claims_more_than_wlength_is_refused` (M78), `a_scratch_buffer_too_small_for_the_data_stage_is_refused_unsent` (M79), `the_descriptor_counts_reach_reader_info` (M80) |
| M81-M83 | `Secure` sends `XfrBlock` / `Mechanical` sends `GetSlotStatus` / `Mechanical` always sends lock | `a_pin_verification_is_one_secure_message_and_the_cards_answer_comes_back` (M81, 6 more), `lock_and_unlock_send_function_04h_and_05h_and_report_the_slot_status` (M82, M83) |
| M84, M85 | `power_on_atr`: error length dropped / the whole buffer parsed | `an_atr_the_standard_refuses_is_an_error_that_keeps_the_bytes_and_the_length`, one more each |
| M86-M89 | queue: slot not freed after an answer, busy-slot check removed, `>=` became `>`, `bMaxCCIDBusySlots` 0 not read as 1 | `commands_to_two_slots_are_both_sent_before_either_is_answered_and_answers_may_cross` (M86), `a_slot_takes_one_command_at_a_time` (M87), `a_command_beyond_bmaxccidbusyslots_is_not_sent_until_one_is_answered` (M88), `a_descriptor_that_says_zero_busy_slots_is_read_as_one` (M89) |
| M90, M107, M102 | queue: the extension count shared by all slots / not bounded / not reset by a new command | `each_slot_counts_its_own_time_extensions` (M90, M107), `the_extension_count_starts_again_with_each_command_on_a_slot` (M102) |
| M91, M92, M106 | queue: `bSeq` check removed / idle-slot check removed / type check removed | `an_answer_for_an_idle_slot_or_with_the_wrong_seq_or_type_is_refused` |
| M93, M105 | synchronous commands not refused while a command is queued / `submit` does not record the command | `a_command_that_waits_for_its_own_answer_is_refused_while_one_is_queued` (M93), 18 tests (M105) |
| M94, M99, M100, M101, M110 | queue: a failure / a reserved status does not free the slot, copy before freeing, chain check removed / applied below extended level | `a_failed_command_makes_its_slot_idle_and_leaves_the_other_busy` (M94), `a_reserved_status_also_ends_the_command` (M99), `a_response_that_does_not_fit_frees_the_slot_and_reports_the_size` (M100), `a_queued_response_in_several_blocks_is_refused_at_extended_level_and_the_slot_stays_busy` (M101), `below_extended_level_bchainparameter_is_ignored_on_the_queue_too` (M110) |
| M95, M96 | ABORT with queued commands: other slots not checked / own slot not freed | `an_abort_is_refused_unsent_while_another_slot_has_a_queued_command` (M95), `an_acknowledged_abort_makes_its_slot_idle_again` (M96) |
| M97, M98, M109 | `submit`: slot range check removed / scratch buffer ignored; `poll_response` with nothing in flight reads | `a_slot_above_the_highest_and_a_command_larger_than_one_message_are_refused_unsent` (M97, M98), `polling_with_nothing_in_flight_reads_nothing` (M109) |
| M103, M104, M108 | `Secure` chain blocks / continuation sent as `XfrBlock`; the below-extended size check removed | `a_modification_structure_larger_than_one_message_is_chained_at_extended_level` (M103), `a_secure_answer_in_several_blocks_is_joined_with_empty_secure_messages` (M104), `a_structure_larger_than_one_message_is_refused_unsent_below_extended_level` and `an_apdu_larger_than_the_message_length_minus_ten_is_refused_unsent` (M108) |
| M39-M45 | interrupt parse, transport errors, `TransportLength`, slot in command, type check, `BufferTooSmall` | one named test each |
| M111-M130 | `Reader::set_parameters_from_atr` and `parameters_from_atr`: `TA1` ignored / `TC1` dropped / `BWI` and `CWI` swapped / CRC bit dropped / `dwFeatures` 40h not honoured / clock stop sent to a reader that lacks 100h / `dwProtocols` not checked / implicit parameters accepted / `IFSC` 00h not refused / `Default` ignored / specific mode obeys `Default` / state L sent as H / `TA2` ignored by `select_protocol` / `WI` default 11 / `TC2` 00h accepted / `BWI` bound 10 / `BWI` and `CWI` defaults wrong / answer taken from `GetParameters` / `IFSC` FFh not refused / `bNadValue` 01h | `a_t0_atr_gives_the_five_fields_from_ta1_tc1_and_tc2` (M111, M112), `a_t1_atr_gives_the_seven_fields_from_the_first_bytes_for_t1` (M113, M114, M130), `a_reader_that_negotiates_by_itself_is_sent_nothing` (M115), `clock_stop_is_requested_only_of_a_reader_that_declares_it` (M116, M122), `a_protocol_the_reader_does_not_list_is_not_sent` (M117), `reserved_and_implicit_values_are_refused_not_guessed` (M118, M119, M125, M126, M129), `a_card_in_negotiable_mode_may_be_asked_for_the_defaults_a_card_in_specific_mode_may_not` (M120, M121), `the_protocol_is_the_one_ta2_names_else_the_first_offered` (M123), `the_defaults_fill_what_the_atr_leaves_out` (M124), `a_t1_atr_without_bytes_for_t1_has_ifsc_32_bwi_4_cwi_13_and_the_lrc` (M127), `a_reader_without_automatic_negotiation_gets_the_structure_and_reports_back` (M128); all in `tests/atr_parameters.rs` |
| M131, M132 | `submit_secure` sends `wLevelParameter` 0002h instead of 0000h / queues the structure as an `XfrBlock` | `a_queued_pin_operation_is_a_secure_message_and_does_not_hold_up_another_slot` (M131, M132), `a_queued_pin_operation_obeys_the_same_limits_as_a_queued_apdu` (M131, M132); in `tests/queue.rs` |
| M133-M167 | ICCD: `IccPowerOn` byte 0 / `reader_resolves` true / CCID accepted as ICCD / B read as A / interface number 0 / tiny or character level accepted / wrong power requests / no wait / only 40h busy / bound off by one / wrong `wLength` or length after 20h / chain acknowledgement or status checks relaxed / mute ignored / wrong `bLevelParameter` or its byte / size, buffer and length checks removed / delay zero or big endian / polls uncounted / chain `bResponseType` checks relaxed / no `XFR_BLOCK` 10h / status and error swapped / `SLOT_STATUS` request and capabilities wrong / (M167) `wLevelParameter` 0010h sent as 0000h | the tests of `tests/iccd.rs` named in the ROADMAP rows |
| M200 | `from_tpdu_configuration` check dropped (TPDU accepted by any constructor) | the tests named beside the id in `ROADMAP.md` |
| M201 | TPDU `reader_resolves` true | the tests named beside the id in `ROADMAP.md` |
| M202, M203 | `Reader` sends an APDU / queues one on a TPDU reader | the tests named beside the id in `ROADMAP.md` |
| M204, M205 | `T1Reader` level / T=1 check removed | the tests named beside the id in `ROADMAP.md` |
| M206-M209 | block room check removed; IFSC not clamped; `dwMaxIFSD` ignored; CRC counted as one byte | the tests named beside the id in `ROADMAP.md` |
| M210, M221 | `bBWI` always 00h | the tests named beside the id in `ROADMAP.md` |
| M211, M212 | S request bound loosened; empty chained I-block accepted | the tests named beside the id in `ROADMAP.md` |
| M213, M214 | `ICC_MUTE` with no card retried; parity error read as time-out | the tests named beside the id in `ROADMAP.md` |
| M215, M219, M220 | no resynchronisation after a failure; IFS not repeated after one; IFS request repeated every command | the tests named beside the id in `ROADMAP.md` |
| M216-M218 | warm reset forgotten; `ResponseTooLarge` sizes swapped; empty command check removed | the tests named beside the id in `ROADMAP.md` |
| M222 | ICCD version B: 10h asked only after the first response part | the tests named beside the id in `ROADMAP.md` |
| M230-M249, M251 | `T0Reader`: case 1 sent with five bytes; TPDU direction rules; Le 00 read as none; data ACKed all at once; answer checks relaxed; status bytes swapped; response buffer errors; options ignored; capabilities; setup checks; APDU parse error; ENVELOPE buffer ignored; `bBWI` 1; a failed TPDU ignored | the tests named beside the id in `ROADMAP.md` |
| M250 | one time extension counts as a thousand | `a_time_extension_is_followed_by_the_final_answer`, 5 more |
| M255-M274 | PPS: each reason not to send removed; `PPS1` and `SetParameters` wrong or dropped; trailing bytes, mute, parity and incomplete responses misread; request cut short | the tests named beside the id in `ROADMAP.md` |
| M280-M291 | PIN entry: prologue not filled or at the wrong offset; 05h / 06h swapped; I-blocks sent by `XfrBlock`; refusals removed; `Secure` sent as `XfrBlock`; no resynchronisation after a failure | the tests named beside the id in `ROADMAP.md` |
| M292-M295 | `T1Reader`: S(ABORT request) or S(IFS request) not counted; the chain bound removed; an abortion treated as a failure that needs resynchronisation | the tests added for them in `tests/tpdu.rs` |
| M300-M308, M321 | PPS against the reader: `f (max.)` / 1 MHz bound dropped; rate `<=` became `<`; `TA1` proposed anyway; `BeyondReader` reported as `NotNeeded`; listed clocks / rates ignored; lowest listed rate used; `dwMaxDataRate` ignored; `dwDefaultClock` read from `dwMaximumClock` | the tests named beside the id in `ROADMAP.md` |
| M309-M314 | deactivation: none after a failed PPS / a failed `IccPowerOff` swallowed (PPS); none after a mute card / sent with no card / failure swallowed / sent for any failed TPDU | the tests named beside the id in `ROADMAP.md` |
| M315-M320 | ICCD Interrupt-IN: present and changed swapped; `HardwareError` accepted; version A check removed; overlong count clamped; endpoint read for version A / the wrong transfer type | the tests named beside the id in `ROADMAP.md` |
| M330-M345 | the reader's limits: `TA1` taken or dropped unconditionally; no lower pair looked for; `F` above `Fi`; the card's code for 372 lost; code 0 used for 372; tie and order reversed; 00000010h / 00000020h ignored or over-applied; a pair no faster than `Fd`, `Dd` taken; specific mode sent anyway; `can_change_mode` fixed; `bmFindexDindex` left at `TA1`; listed rates ignored. M333 (the `Di` bound removed) survives: it cannot change a result | the tests named beside the id in `ROADMAP.md` |
| M346, M348-M354 | no `Fd`, `Dd` forced where the PPS is the host's; `11h` for a 4 MHz card (each place); listed clocks not passed on by `set_parameters_from_atr_within`; a refused `SetParameters` after the PPS not followed by `IccPowerOff`, or its failure swallowed | the tests named beside the id in `ROADMAP.md` |
