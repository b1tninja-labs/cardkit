# ccid-proto roadmap fragment

Source: USB-IF *Smart Card CCID Specification* Rev 1.1, cited as `CCID 1.1 §x`. Design: `docs/design/ccid-proto.md`.

Status: `[ok]` the named test exists, passes, and failed when the code was deliberately broken (the mutation id
is in the Test cell; the mutations are listed in `README.md`). `[unread]` the test passes but the anchor could
not be read cleanly from the source. `[open]` not done, or nothing to test.

Test = `file::function` under `tests/`, or `src/<module>::tests::function` for unit tests.

## Conventions and framing

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `dwLength` is little endian | CCID 1.1 §1.3 | commands::xfr_block_dw_length_little_endian [M2] |
| [ok] | `wLevelParameter` is little endian | CCID 1.1 §1.3, §6.1.4 | commands::xfr_block_level_parameter_little_endian [M10] |
| [ok] | `wLangId` is little endian | CCID 1.1 §6.1.11.2 | secure::secure_pin_verification_v11a [M9] |
| [ok] | Bulk header is 10 bytes; `bSlot` at 5, `bSeq` at 6 | CCID 1.1 §6 | framing::header_offsets [M1]; commands::icc_power_on; commands::icc_power_off [B36] |
| [ok] | `dwLength` excludes the 10 byte header | CCID 1.1 §6 | commands::xfr_block_tpdu [M14] |
| [ok] | Bulk-IN header: `bStatus` at 7, `bError` at 8, one message byte at 9 | CCID 1.1 §6.2 | responses::data_block_failed_icc_mute [M16, B37] |
| [ok] | Interrupt-IN messages have no header and no `dwLength` | CCID 1.1 §6.3 | interrupt::hardware_error [B11, B38]; interrupt::notify_three_slots |
| [ok] | A command type on the Bulk-IN parser (and the reverse, and an Interrupt type on either) is `WrongDirection`; an unassigned byte is `UnknownMessageType` | CCID 1.1 Tables 6.1-1, 6.2-1, 6.3-1 | framing::direction_is_enforced [B19] |
| [ok] | A short buffer is the distinct `Truncated` error (every proper prefix of every vector) | CCID 1.1 §6.2.7 | common::check_command via every commands:: and responses:: vector [B35]; responses::interrupted_response_is_truncated [B35] |
| [ok] | Surplus bytes are `TrailingBytes` | design §8 | common::check_command [M12] |
| [ok] | `bulk_frame_len` gives `10 + dwLength` from the first 10 bytes | CCID 1.1 §6 | framing::frame_length_from_header [B15] |
| [ok] | The maximum message length is configuration, not a constant | CCID 1.1 §5.1 `dwMaxCCIDMessageLength` | framing::too_long_uses_the_configured_limit [B16, C4] |
| [ok] | Encoders write RFU bytes as zero; decoders ignore them unless `strict_rfu` | CCID 1.1 §1.2 | framing::strict_rfu [B17]; common::check_command (byte-exact) |
| [ok] | Encoders report `BufferTooSmall` and never write past the length they return | design §8 | framing::buffer_too_small [B18] |
| [ok] | `Response::answers`: same slot, same seq, response type of Table 6.1-1 | CCID 1.1 §3.1.3, Table 6.1-1 | responses::answers_matches_slot_seq_and_type [B32] |
| [open] | Zero length packet after a Bulk-IN message that is a multiple of `wMaxPacketSize` | CCID 1.1 §3.1.3 | none: USB layer, not a codec concern (source readable, §3.1.3; nothing to encode or decode) |
| [ok] | Device side: a command to a busy slot is refused, with `CMD_SLOT_BUSY`; a time extension does not end a command; only the response of the pending command's `bSeq` and type frees the slot (`SlotState`) | CCID 1.1 §3.1.3, §6.2.6 | slot_rules::a_command_to_a_busy_slot_is_refused_with_cmd_slot_busy; slot_rules::a_time_extension_does_not_end_the_command; slot_rules::only_the_response_type_and_seq_of_the_pending_command_end_it; slot_rules::a_busy_slot_is_reported_before_a_power_rule_and_resume_frees_it [B46, B48, B49, B50, B60, B65] |
| [ok] | Device side: `PC_to_RDR_Abort` is admitted to a busy slot and takes the place of the aborted command | CCID 1.1 §5.3.1, §6.1.13 | slot_rules::abort_is_admitted_to_a_busy_slot_and_takes_its_place [B47] |
| [unread] | Device side: with automatic activation the first `IccPowerOn` must use `bPowerSelect` 00h. "First" is read as first since insertion or resume (the sentence says "for a slot which was previously inactive"; the count from insertion or resume is how the same section counts later). No `bError` is named, so none is given | CCID 1.1 §6.1.1 | slot_rules::automatic_activation_requires_00h_in_the_first_power_on; slot_rules::only_the_first_power_on_since_insertion_or_resume_is_bound_to_00h; slot_rules::a_response_reporting_no_icc_counts_as_removal [B51, B52, B53, B58, B59] |
| [ok] | Device side: a new `bPowerSelect` for an active slot is refused; the slot must be powered off first. The same value is a warm reset | CCID 1.1 §6.1.1 | slot_rules::an_active_slot_keeps_its_voltage_until_powered_off; slot_rules::a_failed_power_on_of_an_active_slot_keeps_the_applied_voltage; slot_rules::a_failed_power_on_records_no_voltage; slot_rules::deactivation_by_the_device_allows_a_new_voltage [B54, B55, B56, B57] |
| [open] | Device side, not modelled: the `bMaxCCIDBusySlots` limit on active slots (no failure code is named for it), `CMD_ABORTED` answers between a control pipe ABORT and its `PC_to_RDR_Abort`, and the 10 ms a slot stays unpowered (needs a clock) | CCID 1.1 §3.1.3, §5.3.1, §6.1.1 | none |

## bStatus and bError

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `bmICCStatus` is bits 1-0, `bmRFU` bits 5-2, `bmCommandStatus` bits 7-6; `SlotStatus::new` inverts it | CCID 1.1 §6.2.6 Table 6.2-3 | framing::status_bit_positions [M5, C5] |
| [ok] | `bmCommandStatus` 3 is RFU and `bError` is not read as an error code | CCID 1.1 §6.2.6 | framing::outcome_rfu_command_status [C3] |
| [ok] | `bmCommandStatus` 2 makes `bError` a BWT/WWT multiplier | CCID 1.1 §6.2.6 | responses::data_block_time_extension [B22] |
| [ok] | Error codes -1..-17 and -32 have the byte values of Table 6.2-2 (re-derived from the PDF, `pdftotext -raw`) | CCID 1.1 §6.2.6 Table 6.2-2 | status::tests::error_codes_match_table_6_2_2 [M11, C2] |
| [ok] | 01h..7Fh is a parameter index, 00h is "command not supported", 81h..C0h is user defined | CCID 1.1 §6.2.6 Table 6.2-2 | framing::error_ranges [B21] |
| [ok] | Every `bError` value survives `kind()` and `from_kind()` | CCID 1.1 §6.2.6 | framing::error_byte_round_trip [M11, C2] |
| [ok] | Unimplemented slot is reported as index 5 | CCID 1.1 §6.2.7 | responses::data_block_slot_does_not_exist [C1] |

## Bulk-OUT messages (type byte and layout)

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `PC_to_RDR_IccPowerOn` 62h: `bPowerSelect` at 7, values 00h-03h | CCID 1.1 §6.1.1 | commands::icc_power_on; commands::power_select_values; commands::power_select_out_of_range [K, B1] |
| [ok] | `PC_to_RDR_IccPowerOff` 63h | CCID 1.1 §6.1.2 | commands::icc_power_off [K] |
| [ok] | `PC_to_RDR_GetSlotStatus` 65h | CCID 1.1 §6.1.3 | commands::get_slot_status [K] |
| [ok] | `PC_to_RDR_XfrBlock` 6Fh: `bBWI` at 7, `wLevelParameter` at 8, `abData` at 10 | CCID 1.1 §6.1.4 | commands::xfr_block_tpdu; commands::xfr_block_level_parameter_little_endian; commands::xfr_block_extended_level_0010 [K, B2] |
| [ok] | `PC_to_RDR_GetParameters` 6Ch and `PC_to_RDR_ResetParameters` 6Dh stay distinct | CCID 1.1 §6.1.5, §6.1.6 | commands::get_and_reset_parameters [K] |
| [ok] | `PC_to_RDR_SetParameters` 61h: `bProtocolNum` at 7, `dwLength` 5 (T=0) or 7 (T=1), mismatch rejected | CCID 1.1 §6.1.7 | commands::set_parameters_t0; commands::set_parameters_t1; commands::set_parameters_protocol_length_mismatch [K, M6] |
| [ok] | T=0 protocol data structure, 5 bytes, field order | CCID 1.1 §6.1.7 | commands::set_parameters_t0 [B3] |
| [ok] | T=1 protocol data structure, 7 bytes, field order, BWI high / CWI low nibble | CCID 1.1 §6.1.7 | commands::set_parameters_t1 [M3] |
| [ok] | `bmTCCKST1` bit 0 checksum (0 LRC, 1 CRC), bit 1 convention | CCID 1.1 §6.1.7 | commands::tcck_st1_bits [C6] |
| [ok] | `bClockStop` is 00h-03h, other values rejected | CCID 1.1 §6.1.7 | responses::parameters_inconsistent [B27] |
| [ok] | 2-wire, 3-wire, I2C structures (80h-82h) are not defined and not representable | CCID 1.1 §6.1.7 | commands::set_parameters_protocol_length_mismatch [C13] |
| [ok] | `PC_to_RDR_Escape` 6Bh: `abData` at 10, opaque | CCID 1.1 §6.1.8 | commands::escape [K, B4] |
| [ok] | `PC_to_RDR_IccClock` 6Eh: `bClockCommand` at 7, 00h or 01h | CCID 1.1 §6.1.9 | commands::icc_clock [K, B5] |
| [ok] | `PC_to_RDR_T0APDU` 6Ah: `bmChanges` at 7, `bClassGetResponse` at 8, `bClassEnvelope` at 9 | CCID 1.1 §6.1.10 | commands::t0_apdu [K, M15, C7] |
| [ok] | `PC_to_RDR_Secure` 69h: `bBWI` at 7, `wLevelParameter` at 8, `abData` at 10 | CCID 1.1 §6.1.11 | secure::secure_pin_verification_v11a; secure::secure_continuation_v11e [K, M10] |
| [ok] | `PC_to_RDR_Mechanical` 71h: `bFunction` at 7 | CCID 1.1 §6.1.12 | commands::mechanical [K, B6] |
| [ok] | `PC_to_RDR_Abort` 72h | CCID 1.1 §6.1.13 | commands::abort [K] |
| [ok] | `PC_to_RDR_SetDataRateAndClockFrequency` 73h: `dwLength` 8, clock at 10, rate at 14 | CCID 1.1 §6.1.14 | commands::set_data_rate_and_clock_frequency; commands::set_data_rate_wrong_length [K, B7] |
| [ok] | Control-pipe ABORT: 21h, 01h, `wValue` = `bSeq << 8 \| bSlot`, `wLength` 0 | CCID 1.1 §5.3.1 | framing::abort_control_request [M7, B20] |

## Secure: PIN structures

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `abData` is an operation structure only for `wLevelParameter` 0000h and 0001h | CCID 1.1 §6.1.11 | secure::secure_continuation_v11e [B30] |
| [ok] | Operations 02h, 03h, 04h carry no structure (`dwLength` 1) | CCID 1.1 §6.1.11.1 | secure::secure_operations_without_structure_v11c; secure::malformed_pin_structures [C14] |
| [ok] | PIN Verification structure: offsets 11..24, APDU at 25 | CCID 1.1 §6.1.11.2 | secure::secure_pin_verification_v11a [M9, C12] |
| [ok] | PIN Modification fixed part: offsets 11..23 | CCID 1.1 §6.1.11.7 | secure::secure_pin_modification_v11b [M17, C8] |
| [ok] | Operation 06h carries the 3 byte `bTeoPrologue` | CCID 1.1 §6.1.11.8 | secure::secure_operations_without_structure_v11c; secure::malformed_pin_structures [B31] |
| [ok] | `bmFormatString`, `bmPINBlockString`, `bmPINLengthFormat` bit fields | CCID 1.1 §6.1.11.4-6 | pin::tests::format_string_bits_from_8_2_2; pin::tests::block_and_length_format_bits_from_8_2_2 [B25, B26, C10, C11] |
| [ok] | The codec does not enforce "only INS 20h or 24h" | CCID 1.1 §6.1.11 | secure::secure_does_not_police_ins [B34] |
| [ok] | Optional helper: the INS of `abPINApdu` is 20h or 24h (`check_pin_apdu_ins`, `PinOperation::check_ins`); no parser calls it. A modification whose APDU cannot be located (A6) gives `None` | CCID 1.1 §6.1.11.7 | check_ins::only_ins_20h_and_24h_pass; check_ins::an_apdu_without_an_ins_byte_is_too_short; check_ins::the_operation_checks_the_apdu_it_carries; check_ins::nothing_is_said_where_the_apdu_cannot_be_located [B61, B62, B63] |

## Bulk-IN messages

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `RDR_to_PC_DataBlock` 80h: `bChainParameter` at 9, `abData` at 10 | CCID 1.1 §6.2.1 | responses::data_block_ok; responses::data_block_chain_parameter [K, B8] |
| [ok] | `RDR_to_PC_SlotStatus` 81h: `bClockStatus` at 9 | CCID 1.1 §6.2.2 | responses::slot_status [K, B9] |
| [ok] | `RDR_to_PC_Parameters` 82h: `bProtocolNum` at 9 (not 7) | CCID 1.1 §6.2.3 | responses::parameters_t0_protocol_num_at_offset_9 [K, M4] |
| [ok] | A failed `SetParameters` response still carries the full structure; parsing does not require status ok | CCID 1.1 §6.2.3 | responses::parameters_failed_set_parameters_keeps_structure [B13] |
| [ok] | "Command not supported" answer has `dwLength` 0 and no structure | CCID 1.1 §6.2.3 | responses::parameters_command_not_supported_has_no_structure [B14] |
| [ok] | `bProtocolNum` must agree with `dwLength` | CCID 1.1 §6.2.3 | responses::parameters_inconsistent [C15] |
| [ok] | `RDR_to_PC_Escape` 83h: `abData` at 10 | CCID 1.1 §6.2.4 | responses::escape [K, B10] |
| [ok] | `RDR_to_PC_DataRateAndClockFrequency` 84h: clock at 10, rate at 14 | CCID 1.1 §6.2.5 | responses::data_rate_and_clock_frequency [K, M13] |

## Interrupt-IN messages

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `RDR_to_PC_NotifySlotChange` 50h: slot n is bit 2n (state) and 2n+1 (changed) | CCID 1.1 §6.3.1 | interrupt::notify_three_slots; interrupt::notify_four_slots [K, M8, B12] |
| [ok] | `bmSlotICCState` is `ceil(2n/8)` bytes, slots beyond the bytes read 00b | CCID 1.1 §6.3.1 | interrupt::notify_five_slots_two_bytes [B23]; interrupt::set_slot_bits [B24] |
| [ok] | `RDR_to_PC_HardwareError` 51h: 4 bytes, `bSlot` at 1, `bSeq` at 2, code at 3; overcurrent is bit 0 | CCID 1.1 §6.3.2 | interrupt::hardware_error [K, B11, B38, C9] |

## Ambiguities of design section 9

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | A1: Table 6.2-2 is garbled in the layout text; byte values re-read from `pdftotext -raw` (decimal and binary columns agree row by row) | CCID 1.1 §6.2.6 | status::tests::error_codes_match_table_6_2_2 [M11] |
| [ok] | A2: reserved set is "80h and those filling the gaps" (re-read 2026-12-15 with `usb_read`: the User Defined row C0h to 81h and the reserved row now read cleanly). Code decodes 80h, C1h-DFh, E1h-EEh, F1h, F9h, FAh (49 bytes) as `Reserved`; every one of the 256 bytes is classified from the wording | CCID 1.1 §6.2.6 Table 6.2-2 | framing::error_byte_classification_is_exhaustive; framing::error_ranges [B39] |
| [ok] | A3: the text reads cleanly ("bStatus=01xx0000, bError=00h", `dwLength` 0) but the pattern fixes `bmICCStatus` at 0 while every per-command error table lists "0,1,2" for it. Code ignores the pattern and carries `bStatus` raw; the failure is recognised by `bError` 00h with `dwLength` 0 for any `bmICCStatus` | CCID 1.1 §6.2.3 | responses::parameters_command_not_supported_any_icc_status [B40]; responses::parameters_command_not_supported_has_no_structure |
| [ok] | A4: `bFunction` value column says "04h-05h", description lists 01h-05h with "Values 01-03h are included for completeness" (re-read with `usb_read`, unchanged). Code accepts 01h-05h in both directions and rejects 00h and 06h+ | CCID 1.1 §6.1.12 | commands::mechanical [B41] |
| [ok] | A5: XfrBlock ("only used" at character or TPDU level for T=1) and Secure ("only used for character level exchanges") disagree on when `bBWI` is used. Both texts read cleanly now; code carries the byte at offset 7 for both messages, any value | CCID 1.1 §6.1.4, §6.1.11 | commands::bwi_is_carried_by_xfr_block_and_secure [B42, B43] |
| [open] | A6: PIN Modify layout after `wLangId`. Offsets 11..23 are typed; the rest stays raw in `PinModify::tail`, which `tail_layout()` splits for `bNumberMessage` 01h-03h (prologue at 24 + n, APDU after it) and leaves alone for 00h and FFh. Re-read 2026-12-25 from `pdftotext -raw`: the presence notes on `bMsgIndex2` and `bMsgIndex3` fix 02h and 03h. They do not fix 01h (the note on `bMsgIndex2`, "only present if bNumberMessage is not null", takes in 01h, while the 01h entry names `bMsgIndex1` alone, so 01h is a reading), and nothing gives offsets for 00h or FFh. Which `bConfirmPIN` goes with which count is also unresolved (§6.1.11.7 against the §6.1.11.3 table). So no further field is typed. PC/SC Part 10 §2.5.3, read 2026-12-29, gives `PIN_MODIFY` three message indices at fixed offsets, but that is the structure an application passes to the driver, not the CCID message, so it settles nothing here | CCID 1.1 §6.1.11.7 | secure::secure_pin_modification_v11b; secure::secure_pin_modification_one_message_v11d; secure::secure_pin_modification_two_messages_puts_the_prologue_at_26; secure::modify_tail_layout_refuses_to_guess [B28, B64] |
| [open] | A7: `wPINMaxExtraDigit` byte order is not stated ("XXYYh", XX minimum, YY maximum; §1.3 says little endian). Carried as the two wire bytes (`pin_max_extra_digit`); `pin_digit_limits` offers the little endian reading (minimum is the second wire byte) as a labelled interpretation. Stays open: the spec never says it for this field and no device or second source confirms it. PC/SC Part 10 §2.5.2, read 2026-12-29, agrees that XX is the minimum and YY the maximum, but says of its own structure that byte order is decided by the machine architecture (§2.5.1), so it does not give the wire order | CCID 1.1 §1.3, §6.1.11.2, §6.1.11.7 | secure::pin_digit_limits_interpretation [B44]; secure::secure_pin_verification_v11a; secure::secure_pin_modification_v11b |
| [ok] | A8: `bmPINBlockString` is read per §6.1.11.5 (b7-4 length bits, b3-0 block bytes); the §8 examples agree | CCID 1.1 §6.1.11.5, §8.1.1, §8.2.2 | pin::tests::block_and_length_format_bits_from_8_2_2 [B26] |
| [ok] | A9: limits are runtime configuration, so the 65544 versus 65,538 asymmetry and the "00000h" typo do not matter | CCID 1.1 §6.1.4, §6.2.1 | framing::too_long_uses_the_configured_limit [B16] |
| [ok] | A10: only the §8.1.1 and §8.2.2 examples are used, with every field re-derived from the binary strings; §8.2.1 is not used | CCID 1.1 §8 | secure::secure_pin_verification_v11a; secure::secure_pin_modification_v11b [M9, M17] |
| [ok] | A11: the wrong cross reference "section 4.1 Abort" is §5.3.1 | CCID 1.1 §5.3.1 | framing::abort_control_request [M7] |
| [open] | A12: `CMD_NOT_ABORTED` has no value in Table 6.2-2 (re-read §6.1.13 and §6.2.6 with `usb_read` 2026-12-15: the name appears only in the §6.1.13 error table). No `ErrorKind` variant; the byte decodes as whatever range it falls in | CCID 1.1 §6.1.13 | none |
| [ok] | A13: Parameters response T=0 offsets 10-14 confirmed against `-raw` | CCID 1.1 §6.2.3 | responses::parameters_t0_protocol_num_at_offset_9 [B3] |
| [open] | A14: "bPowerselect error" listed for XfrBlock (probable copy and paste; re-read §6.1.4 2026-12-15, still there, `bError` 7). Informative only, no code | CCID 1.1 §6.1.4 | none |
| [ok] | A15: `PIN_TIMEOUT` and `PIN_CANCELLED` decode as `ErrorKind` for any command, although the Secure error table omits them | CCID 1.1 §6.1.11.10, Table 6.2-2 | status::tests::error_codes_match_table_6_2_2 [M11] |
| [ok] | A16: `NotifySlotChange` carries no slot count; `SlotChanges` keeps the bytes and the caller supplies the slot count | CCID 1.1 §6.3.1 | interrupt::notify_five_slots_two_bytes [B23] |
| [open] | A17: the overcurrent `bError` is unspecified (re-read §6.3.2 2026-12-15: an over current error is returned in `bStatus` and `bError`, no value). The code makes no assumption; it arrives as an ordinary `ErrorKind` | CCID 1.1 §6.3.2 | none |
| [open] | A18: stray backtick and "Iindicates" are text artefacts. No code consequence | CCID 1.1 §6.1.11.4, §6.1.4 | none |
| [ok] | A19: `bNadValue` and `bIFSC` are not range checked | CCID 1.1 §6.1.7, §6.2.3 | responses::t1_nad_and_ifsc_are_not_range_checked [B33] |
| [open] | A20: the design document has no ambiguity numbered A20 (A19 is followed by A21); nothing to implement or test | design §9 | none |
| [open] | A21: what `bPINOperation` 05h carries is unstated (re-read §6.1.11.1 and §6.1.11.9 2026-12-15: only "Re-send last I-Block, valid only if T = 1"). Carried as raw bytes in `ResendLastIBlock { rest }` | CCID 1.1 §6.1.11.1 | secure::operation_05_is_opaque [B29] |

## Not verified

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | No rendered page image of the PDF was inspected; "read from the PDF" means `pdftotext -raw` | design §11 | none |
| [open] | No real device or libccid source was consulted; every full message vector is hand assembled. PC/SC Part 10 was read 2026-12-29 (A6, A7); it defines the structures an application passes to a driver, not CCID messages | design §10 | none |
| [ok] | `no_std` holds: the crate builds for the bare-metal targets `thumbv7em-none-eabi` and `thumbv6m-none-eabi` | `Cargo.toml` | `cargo build -p ccid-proto --target thumbv7em-none-eabi` (also `thumbv6m-none-eabi`); fails with E0463 when `extern crate std;` is made unconditional in `src/lib.rs` [B45]. Run on the default toolchain only: the 1.85 toolchain here has no bare-metal target installed |
| [ok] | The crate builds and its tests pass on Rust 1.85.0 (the declared MSRV) | `docs/msrv.md` | `cargo +1.85.0 test -p ccid-usb --test proto` passes (run by hand on 2026-11-13; the `msrv` job of GitHub Actions run 43543617695 on `main`, 2026-11-14, ran `cargo test` on 1.85 for the workspace and concluded success) |
| [ok] | `cargo clippy --all-targets -- -D warnings` is clean on the 1.85.0 toolchain | `docs/msrv.md` | `cargo +1.85.0 clippy --all-targets -- -D warnings` failed on `clippy::precedence` at `src/interrupt.rs` lines 51 and 85 before they were parenthesised (the failing run is the proof) and passes after; run by hand 2026-11-13; the `msrv` job of GitHub Actions run 43543617695 on `main`, 2026-11-14, also ran this clippy command on 1.85 and concluded success |

## Robustness under damaged and hostile input

Seeded pseudo-random sweeps. Each row failed when the code it covers was deliberately broken.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | Damaged Bulk messages are refused, or parse to a value that encodes and parses to itself | CCID 1.1 §6.1, §6.2 | `crates/ccid-usb/tests/proto/robust.rs::damaged_messages_round_trip_when_they_parse` |
| [ok] | Damaged PIN structures are refused, or encode back to the same bytes | CCID 1.1 §6.1.11 | `crates/ccid-usb/tests/proto/robust.rs::damaged_pin_structures_round_trip_when_they_parse` |
| [ok] | Over random commands, responses, removals and resumes, a slot is freed only by a final response with the sequence number and type of the command it holds | CCID 1.1 §6.1, §6.2 | `crates/ccid-usb/tests/proto/robust.rs::a_slot_is_freed_only_by_the_response_of_the_command_it_holds` |
| [ok] | Any slot number is answered by the slot change map: none overflows | CCID 1.1 §6.3.1 | `crates/ccid-usb/tests/proto/robust.rs::any_slot_number_is_answered_by_the_slot_change_map` |
