# `ccid_usb::proto`

The CCID message codec. It was the crate `ccid-proto` until 2026-12-30; the mutation record below was made then.

A codec for the messages of the USB *Smart Card CCID Specification* Rev 1.1 (22 April 2005), cited in the
documentation as `CCID 1.1 §x.y`. No I/O, no dependencies, no allocation, `unsafe` forbidden by the workspace
lint table.

- `#![no_std]`. Parsing borrows from the input slice. Encoding writes into a caller supplied `&mut [u8]` and
  returns the length written, or `Error::BufferTooSmall`.
- All 21 messages: 14 Bulk-OUT (`Command`), 5 Bulk-IN (`Response`), 2 Interrupt-IN (`Interrupt`).
- `SlotStatus` and `SlotError` are newtypes over the raw `bStatus` and `bError` bytes, so every byte round
  trips; `outcome` and `ErrorKind` give the typed reading.
- Source of truth: `docs/design/ccid-proto.md`. The status of every obligation is in `roadmap/ccid-proto.md`.

```rust
use ccid_usb::proto::{Command, CommandBody, Limits, PowerSelect};

let cmd = Command { slot: 1, seq: 5, body: CommandBody::IccPowerOn { power_select: PowerSelect::V3_0 } };
let mut buf = [0u8; 10];
let n = cmd.encode_into(&mut buf).unwrap();
assert_eq!(&buf[..n], &[0x62, 0, 0, 0, 0, 1, 5, 2, 0, 0]);
assert_eq!(Command::parse(&buf[..n], &Limits::default()).unwrap(), cmd);
```

## Deviations from the design document's API sketch

1. **No `alloc`, no `Vec`.** The design sketch used `Vec<u8>` payloads behind an `alloc` feature. The
   brief for this crate is `no_std` without allocation, so payloads are `&'a [u8]` borrowed from the input and
   `Command`, `Response`, `Interrupt` carry a lifetime. `encode(&self, out: &mut Vec<u8>)` is dropped;
   `encode_into` plus `encoded_len` remain.
2. **`Secure` carries raw `abData`.** The sketch had `SecurePayload::{Operation, Continuation}` inside
   `CommandBody::Secure`. With `wLevelParameter` 0001h the operation structure may be cut off by the chaining,
   so parsing it inside `Command::parse` could reject a valid message. `CommandBody::Secure` holds the bytes;
   `pin_operation(level, data)` or `PinOperation::parse(data)` gives the typed view, `PinOperation::encode_into`
   builds the bytes.
3. **PIN Modify is partly opaque (A6).** `PinModify` types offsets 11..=23 and keeps the rest in `tail`
   instead of `msg_index: [Option<u8>; 3]`, `teo_prologue` and `apdu`. `PinModify::tail_layout()` applies the
   design's proposed reading for `bNumberMessage` 01h-03h and returns `None` for 00h and FFh, where the design
   proposed a guess ("zero index bytes"). Not guessing is what the brief asks for.
4. **`wPINMaxExtraDigit` is two wire bytes (A7)**, `pin_max_extra_digit: [u8; 2]`, not `min_digits` and
   `max_digits`.
5. **Operation 05h is `ResendLastIBlock { rest }` (A21)**, carrying the bytes after `bPINOperation`, not a
   unit variant.
6. **`ClockStatus::Rfu(u8)`** instead of an error for values above 03h, so a `SlotStatus` response always
   round trips. The enumerated fields of commands (`bPowerSelect`, `bClockCommand`, `bFunction`,
   `bProtocolNum`) do return `Error::BadFieldValue`, whose `offset` is the index a device reports in `bError`.
7. **Reserved bytes that are not kept.** The RFU byte of `RDR_to_PC_Escape` and
   `RDR_to_PC_DataRateAndClockFrequency`, and `bProtocolNum` of a `Parameters` response with `dwLength` 0, are
   not stored; encoders write 00h. Decoders only look at them when `Limits::strict_rfu` is set (the first two).
8. **`LengthRule`** has `Exactly` and `OneOf` only (no `AtLeast`; nothing needs it). `Error` is `Copy`.
9. **`ClockStop` above 03h is an error** (`BadFieldValue`) on parse, also in responses.
10. **`SlotChanges` borrows its bytes** and has a `set` helper and `byte_len_for_slots`; there is no `from_bytes`
    owning variant. `present` and `changed` return `false` beyond the bytes (the spec says unused slots read 00b).
11. **Control-pipe constants** `ABORT_BM_REQUEST_TYPE` and `ABORT_B_REQUEST` are exported next to
    `abort_request_wvalue` and `abort_request_setup`.
12. **The device-side rules are optional.** The sketch had none. `check_pin_apdu_ins` and
    `PinOperation::check_ins` check the Secure INS (S14), and `SlotState` applies the busy slot, Abort and power
    rules of one slot (CCID 1.1 §3.1.3, §5.3.1, §6.1.1). No parser calls either, and a test proves that
    `Command::parse` accepts any INS.
13. **Check order of `parse`**: header present, type known and in this direction, `dwLength` against the
    message's own rule (`BadLength`), against `Limits` (`TooLong`), then `Truncated`, `TrailingBytes`, then the
    fields. This makes every proper prefix of a valid message `Truncated`.

Not in scope (and not tested): the zero length packet after a Bulk-IN transfer that is a multiple of
`wMaxPacketSize` (CCID 1.1 §3.1.3) belongs to the USB layer. `SlotState` does not model the
`bMaxCCIDBusySlots` limit, the `CMD_ABORTED` window of a control pipe ABORT or the unpowered time of a slot.

## Mutation record ("a test that cannot fail is not a test")

Each row is a deliberate one-line break of the implementation, run with `cargo test -p ccid-usb --test proto`, followed by
a revert. All 118 broke at least one test; the full lists of failing tests were checked by script. Selected rows:

| Id | Break | Failed |
|---|---|---|
| M1 | `bSlot` and `bSeq` offsets swapped in `Header::parse` | `header_offsets`, `icc_power_on`, 31 more |
| M2 | `dwLength` read big endian | `xfr_block_dw_length_little_endian`, `header_offsets`, 23 more |
| M3 | BWI and CWI nibbles swapped | `set_parameters_t1` |
| M4 | `Parameters` response reads `bProtocolNum` at offset 7 | `parameters_t0_protocol_num_at_offset_9`, 8 more |
| M5 | `bmCommandStatus` read from bits 5-4 | `status_bit_positions`, `data_block_failed_icc_mute`, 5 more |
| M6 | `SetParameters` writes `bProtocolNum` at offset 8 | `set_parameters_t1` |
| M7 | ABORT `wValue` slot/seq swapped | `abort_control_request` |
| M8 | `present()` reads the changed bit | `notify_three_slots`, `notify_four_slots` |
| M9 | `wLangId` big endian | `secure_pin_verification_v11a` |
| M10 | `wLevelParameter` big endian | `xfr_block_level_parameter_little_endian`, 2 more |
| M11 | `ICC_MUTE` and `XFR_PARITY_ERROR` bytes swapped | `error_codes_match_table_6_2_2`, 2 more |
| M12 | trailing bytes accepted | every `check_command` vector |
| M13 | `DataRateAndClockFrequency` fields swapped on parse | `data_rate_and_clock_frequency` |
| M14 | frame length without the header | 40 tests |
| M15 | T0APDU class bytes swapped on encode | `t0_apdu` |
| M16 | Bulk-IN `bStatus`/`bError` swapped on parse | 8 tests |
| M17 | PIN modify old/new insertion offsets swapped | `secure_pin_modification_v11b`, 1 more |
| K | each of the 21 `bMessageType` constants changed to 7Eh | the vector of that message, every time |
| B1-B38 | field offsets and orders per message, limits, strictness, direction, `answers`, bit helpers, the device-rule check (B34 adds INS enforcement to `Secure`) | at least one named test each |
| B39 | `kind()` maps F1h to `BusyWithAutoSequence` (A2) | `error_byte_classification_is_exhaustive`, `error_byte_round_trip`, `error_ranges` |
| B40 | a `Parameters` response with `dwLength` 0 is refused unless `bmICCStatus` is 0 (A3) | `parameters_command_not_supported_any_icc_status` |
| B41 | `MechanicalFunction::from_u8` accepts 06h (A4) | `mechanical` |
| B42 | `Secure` parse drops `bBWI` (A5) | `bwi_is_carried_by_xfr_block_and_secure` |
| B43 | `XfrBlock` parse drops `bBWI` (A5) | `bwi_is_carried_by_xfr_block_and_secure`, `xfr_block_level_parameter_little_endian` |
| B44 | `pin_digit_limits` minimum and maximum swapped (A7 interpretation) | `pin_digit_limits_interpretation` |
| B45 | `extern crate std;` made unconditional in `lib.rs` | `cargo build --target thumbv7em-none-eabi` fails with E0463 (a build, not a test) |
| B46 | `SlotState`: the busy check is skipped | `a_command_to_a_busy_slot_is_refused_with_cmd_slot_busy` and 1 more |
| B47 | `SlotState`: `Abort` is refused like any command on a busy slot | `abort_is_admitted_to_a_busy_slot_and_takes_its_place` |
| B48 | `SlotState`: a time extension ends the command | `a_time_extension_does_not_end_the_command` |
| B49 | `SlotState`: the response `bSeq` is not compared | `only_the_response_type_and_seq_of_the_pending_command_end_it` and 1 more |
| B50 | `SlotState`: the response message type is not compared | `only_the_response_type_and_seq_of_the_pending_command_end_it` |
| B51 | `SlotState`: the 00h rule applies without automatic activation | `automatic_activation_requires_00h_in_the_first_power_on` and 5 more |
| B52 | `SlotState`: an accepted `IccPowerOn` is not remembered | `only_the_first_power_on_since_insertion_or_resume_is_bound_to_00h` |
| B53 | `SlotState`: removal does not reset "first" | the same and `a_response_reporting_no_icc_counts_as_removal` |
| B54 | `SlotState`: voltage comparison inverted | `an_active_slot_keeps_its_voltage_until_powered_off` and 2 more |
| B55 | `SlotState`: an inactive status does not deactivate | `an_active_slot_keeps_its_voltage_until_powered_off` and 1 more |
| B56 | `SlotState`: a failed `IccPowerOn` records its voltage | `a_failed_power_on_records_no_voltage` |
| B57 | `SlotState`: deactivation keeps the voltage | `deactivation_by_the_device_allows_a_new_voltage` and 2 more |
| B58 | `SlotState`: resume keeps the pending command | `a_busy_slot_is_reported_before_a_power_rule_and_resume_frees_it` |
| B59 | `SlotState`: "no ICC" only deactivates | `a_response_reporting_no_icc_counts_as_removal` |
| B60 | `SlotBusy` reports `CMD_ABORTED` | `a_command_to_a_busy_slot_is_refused_with_cmd_slot_busy` |
| B61 | the INS helper refuses 24h | `only_ins_20h_and_24h_pass`, `the_operation_checks_the_apdu_it_carries` |
| B62 | the INS helper reads byte 0 | `only_ins_20h_and_24h_pass` and 2 more |
| B63 | `check_ins` takes the whole Modify tail as the APDU | `nothing_is_said_where_the_apdu_cannot_be_located`, `the_operation_checks_the_apdu_it_carries` |
| B64 | `tail_layout` leaves out `bNumberMessage` 02h | `secure_pin_modification_two_messages_puts_the_prologue_at_26` and 1 more |
| B65 | `SlotState`: the 00h rule is checked before the busy slot | `a_busy_slot_is_reported_before_a_power_rule_and_resume_frees_it` |
| C1-C15 | constants, `outcome`, bit accessors, `EntryValidation::contains`, 2-wire acceptance, protocol/length agreement | at least one named test each |

M6 is not caught by `set_parameters_t0`: `bProtocolNum` is 00h for T=0 and the bytes at offsets 7 and 8 are both
zero, so only the T=1 vector can tell them apart. The T=1 vector is therefore the one that anchors offset 7.

## Test vectors

The specification contains no hex dump of any message. Every full message in `tests/` was assembled by hand from
the layout tables and is labelled in a comment as `from the spec` (field values quoted from the specification,
byte assembly constructed) or `constructed`. Every `dwLength`, bit pattern and offset was recomputed from the
layout tables (lengths 28 and 41 for V11a and V11b, APDU offsets 25, 30 and 28, `bStatus` 41h/42h/80h, wValue
0A02h, 3580 = 0DFCh, 9600 = 2580h, the NotifySlotChange bytes 1Bh, 03h and 42h). No byte string of the design
document's vectors had to be changed. Two descriptive notes were wrong or missing:

- V20a: the design's remark that swapped state and changed bits "would give 0x0B" is wrong; with the bits
  swapped the vector would be 27h. The vector byte 1Bh itself is right.
- V11d (one message index) had no byte count in the design; it is 39 bytes of `abData` (`dwLength` 27h).
- V17a is built with `bStatus` 01h, as the design's note suggested, so that reading offset 7 gives the wrong
  protocol.
