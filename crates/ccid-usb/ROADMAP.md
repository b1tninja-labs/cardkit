# ccid-usb roadmap fragment

Sources: USB *Smart Card CCID Specification* Rev 1.1, cited `CCID 1.1 §x`, read from a local copy of the standard
(a `pdftotext -layout` extraction, `usb-ccid-1-1.txt`; line ranges in the Anchor cells are of that file). ISO/IEC 7816-3:2006 and
7816-4:2005 (a local copy of the ISO text, cited by clause) and USB 2.0 §5.8.3 were read for the rows that name them; ICCD 1.0 beyond what
`usb-descriptors` already read was NOT.
Design: `docs/design/layers.md` (the `ccid-usb` row of the crate map).

Status: `[ok]` the named test exists, passes, and failed when the code it covers was deliberately broken (the mutation
id `Mn` is in the Test cell; the mutations are listed in `README.md`). `[unread]` the test passes but the anchor
could not be read cleanly, or the rule is an inference the source does not state. `[open]` not done, or nothing to
test.

Test = `file::function` under `tests/`, or `src/<module>::tests::function` for unit tests. Every byte string is
`constructed`: CCID 1.1 contains no hex dump of any message. The scripted pipe in `tests/common/mod.rs` fails the
test if the bytes sent differ from the script, so each row asserts wire traffic, not only a result.

## Descriptor

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | The CCID interface, its bulk and interrupt endpoints, `bMaxSlotIndex`, `dwFeatures`, `dwMaxCCIDMessageLength`, `dwProtocols` and `bMaxCCIDBusySlots` are read from the configuration descriptor | CCID 1.1 §4.3, §5.1 (lines 737-1037), §5.2 (1038-1194) | setup::the_shared_blob_is_read_field_by_field [M32] |
| [ok] | An interface that is ICCD (protocol 01h, 02h, or the bulk fingerprint) is refused as `IccdInterface`; a configuration with no class 0Bh interface is `NoCcidInterface` | CCID 1.1 §4.3; ICCD 1.0 §4.3 (via `usb-descriptors::classify`, whose bulk test is a heuristic) | setup::an_iccd_bulk_descriptor_is_refused_as_iccd, setup::an_iccd_control_interface_is_refused_as_iccd [M30]; setup::a_configuration_without_a_ccid_interface_is_refused |
| [ok] | `bNumEndpoints` must be 2 or 3; a bulk-OUT and a bulk-IN endpoint must exist | CCID 1.1 §4.3, §5.2 (1038-1058) | setup::an_endpoint_count_of_one_is_refused [M33]; setup::a_missing_bulk_in_endpoint_is_refused [M32] |
| [ok] | A CCID interface without a class descriptor is `NoClassDescriptor`; a truncated blob is a framing error | CCID 1.1 §5.1 | setup::a_ccid_interface_without_a_class_descriptor_is_refused [M34]; setup::a_truncated_blob_is_a_framing_error |
| [ok] | A descriptor whose `validate` reports a finding is `InvalidDescriptor` (first finding carried); the lenient parse ignores it but keeps the structural checks | CCID 1.1 §5.1 (via `usb-descriptors::CcidDescriptor::validate`) | setup::a_descriptor_that_fails_validate_is_refused_unless_lenient [M15, M36] |
| [ok] | A TPDU level or a character level reader is `UnsupportedExchangeLevel` | CCID 1.1 §5.1 (lines 952-960), §3.2.3 (681-700) | setup::a_tpdu_level_reader_is_unsupported, setup::a_character_level_reader_is_unsupported [M31] |
| [ok] | A `dwMaxCCIDMessageLength` of 10 or less leaves no room for data and is refused | CCID 1.1 §5.1 (lines 990-1000), §6.1.4 | setup::a_message_length_of_ten_leaves_no_room [M35] |
| [ok] | The slot must not exceed `bMaxSlotIndex` | CCID 1.1 §5.1 | setup::the_slot_must_not_exceed_the_highest_slot_index [M37] |

## Capabilities for `apdu-exchange`

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | Short level: `max_command` is 261 limited by `dwMaxCCIDMessageLength` minus 10, `max_response` 258 limited the same way, `extended` false | CCID 1.1 §5.1, §6.1.4 note ("a short APDU T=1 block is 261 bytes", lines 1617-1621) | setup::short_level_capabilities_follow_the_message_length [M14, M20] |
| [ok] | Extended level: `extended` true, `max_command` 65 544 (chaining carries what one message cannot), `max_response` 65 538 | CCID 1.1 §5.1, §6.1.4 (1596-1621), §6.2.1 (2793-2817) | setup::extended_level_capabilities_allow_chaining [M8] |
| [ok] | At both APDU levels the reader performs GET RESPONSE itself, so `reader_resolves` is true and a `61xx` that reaches the host is not followed | CCID 1.1 §7.3 (T=0 case 4 sequences, lines 3829-3860: the CCID sends `CLA*, C0, 00, 00, ...`; `bClassGetResponse` §5.1 lines 1003-1006); §3.2.2 (659-680) | commands::a_61xx_that_reaches_exchange_is_not_followed_because_the_reader_resolves [M20]; setup::extended_level_capabilities_allow_chaining [M8] |
| [unread] | T=0: the reader answers `6Cxx` itself (case 2) by resending with P3 = SW2, so the response APDU has none and the host resends nothing. CONFIRMED by the standards (re-read 2026-12-15 through the `primarysource` ISO collection: 7816-3 §12.2.3 case 2S.3, §12.2.6 case 2E.2 b), 7816-4 §5.1.3); kept `[unread]` because the only test is the flag, not the byte exchange, which is the reader's | ISO/IEC 7816-3:2006 §12.2.3 case 2S.3, §12.2.6 case 2E.2 b); CCID 1.1 §3.2.2, §7.3 (case 2 "length not accepted by the ICC", from line 3730) | the flag only: setup::short_level_capabilities_follow_the_message_length [M20] |
| [open] | `reader_resolves` is true for every card, but the standards show the resolution only for T=0: a first-answer `6Cxx` of case 4 is passed on unchanged (7816-3:2006 §12.2.5 case 4S.1, §12.2.8 4E.1 a), cases 1 and 3 have no rule, and T=1 carries the APDU unchanged (§12.3.3, §12.3.5); 7816-4:2005 §5.1.3 lets the host re-issue (all three re-read 2026-12-15: §12.2.5 case 4S.1 and §12.2.8 case 4E.1 a) pass a `6X` other than `61`, `62`, `63` on unchanged; Table 14 of §12.2.1 says the card should not use `6C` in cases 1 and 3). Setting it false is a no-op against a resolving reader (the host sees `9000`) and covers those cases; left true because it changes `apdu-exchange` behaviour for this crate | ISO/IEC 7816-3:2006 §12.2, §12.3; ISO/IEC 7816-4:2005 §5.1.3, §7.6.1 | none |

## Commands and sequence numbers

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `IccPowerOn` carries `bPowerSelect`; the ATR comes back as the `abData` of the `DataBlock`, untouched and unparsed; a buffer too small is an error, not a truncation | CCID 1.1 §6.1.1 (1383-1498), §6.2.1 (2750-2817) | commands::power_on_returns_the_atr_bytes_untouched; commands::power_on_with_automatic_voltage_sends_select_zero; commands::an_atr_larger_than_the_buffer_is_an_error_not_a_truncation [M16] |
| [ok] | `IccPowerOff` and `GetSlotStatus` are answered by `SlotStatus`; `bmICCStatus` and `bClockStatus` are reported | CCID 1.1 §6.1.2, §6.1.3, §6.2.2 (2818-2862), §6.2.6 | commands::power_off_and_slot_status_report_icc_and_clock_state |
| [ok] | `bSeq` is owned by the reader: 0 first, incremented per command, wrapping from FFh to 00h; a failed command still consumes its number | CCID 1.1 §3.1.3 (lines 563-565: "a unique command identifier bSeq for each command"), §6.1 | commands::bseq_increments_per_command_and_wraps_after_ff [M1]; commands::a_failed_command_still_consumes_its_seq [M1]; reader::tests::take_seq_counts_from_zero_and_wraps_at_256 |
| [ok] | The slot number is sent in every command | CCID 1.1 §6.1 (offset 5) | commands::the_slot_number_is_sent_in_every_command [M43] |
| [ok] | A response whose `bSlot` differs from the command's is `SlotMismatch` | CCID 1.1 §6.2.1 ("Same as Bulk-OUT message", lines 2766-2772) | commands::a_response_with_the_wrong_slot_is_refused [M2]; commands::the_slot_is_checked_before_the_seq [M2] |
| [ok] | A response whose `bSeq` differs is `SeqMismatch`, time extension messages included | CCID 1.1 §3.1.3 (lines 565-567, 578), §6.2.1 | commands::a_response_with_the_wrong_seq_is_refused [M3]; commands::a_time_extension_with_the_wrong_seq_is_still_a_seq_error [M3] |
| [ok] | A response of the wrong message type is refused | CCID 1.1 Table 6.1-1, Table 6.2-1 (2712-2749) | commands::a_response_of_the_wrong_type_is_refused [M44] |
| [ok] | The shared descriptor blob builds a reader that powers on and selects | CCID 1.1 §5.1, §6.1.1, §6.1.4 | commands::the_shared_blob_builds_a_reader_that_powers_on_and_selects |
| [ok] | A SELECT through `apdu_exchange::exchange` is one `XfrBlock` and one `DataBlock` | CCID 1.1 §6.1.4, §7.3 (3695-3730) | commands::a_select_through_exchange_is_one_xfrblock_and_one_datablock |

## Status, errors and time extension

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `bmCommandStatus` 2 is NOT an error and NOT the answer: the next Bulk-IN message with the same `bSeq` is read | CCID 1.1 §3.1.3 (lines 570-578), §6.2.6 Table 6.2-3 (3115-3126), §7.3 (3795-3825: `bStatus` 80h, `bError` 01h, `dwLength` 0, then the answer) | commands::a_time_extension_is_followed_by_the_final_answer [M4]; commands::a_time_extension_is_not_an_error_and_not_the_answer [M4] |
| [ok] | The number of extensions per command is bounded (configurable, default 32): the N+1th is `TimeExtensionLimit`; 0 refuses the first | CCID 1.1 §6.2.6 sets no bound; the bound is this crate's | commands::the_time_extension_bound_is_exact [M6]; commands::a_bound_of_zero_refuses_the_first_extension [M6] |
| [ok] | `bmCommandStatus` 1 is `CommandFailed` with the raw `bStatus`, the raw `bError` and its Table 6.2-2 reading | CCID 1.1 §6.2.6 (3065-3131), §6.2.7 (3132-3158) | commands::a_failed_status_carries_the_slot_error_code [M10]; commands::a_bad_parameter_index_keeps_its_value [M10] |
| [ok] | `bmCommandStatus` 3 is `ReservedCommandStatus` | CCID 1.1 §6.2.6 Table 6.2-3 ("3 - RFU") | commands::the_reserved_command_status_is_its_own_error [M18] |
| [ok] | A Bulk-IN transfer that ends before `10 + dwLength` bytes is `Interrupted` (the host reads it as `CMD_ABORTED`) | CCID 1.1 §6.2.7 (lines 3149-3157) | commands::a_header_cut_short_is_an_interrupted_response, commands::a_payload_cut_short_is_an_interrupted_response [M9] |
| [ok] | A message longer than its `dwLength` is a `Frame` error | CCID 1.1 §6.2 (`dwLength` excludes the header) | commands::a_message_longer_than_its_dwlength_is_a_frame_error (the check lives in `ccid-proto`, so no break here) |
| [ok] | The backend's own error is carried through unchanged, from Bulk-OUT, from Bulk-IN and through `exchange` | none (design: layers.md §2) | commands::a_bulk_out_failure_is_carried_through_unchanged [M40]; commands::a_transport_error_mid_exchange_is_carried_through_exchange_unchanged [M41] |
| [ok] | A backend that reports more bytes than the buffer is `TransportLength` | none (the contract of `UsbBulk`) | commands::a_transport_that_claims_more_than_the_buffer_is_refused [M42] |
| [ok] | One stray zero-length transfer before a message is skipped, two in a row are `ZeroLengthTransfer` | CCID 1.1 §3.1.3 (lines 580-582: a ZLP follows a Bulk-IN message that is a multiple of the packet size); the skip-once rule is this crate's | commands::one_stray_zero_length_transfer_before_the_message_is_skipped [M19]; commands::two_zero_length_transfers_in_a_row_are_an_error [M11] |

## Sizes and chaining

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | A command larger than `dwMaxCCIDMessageLength` minus 10 is refused unsent below extended level; exactly that size is sent | CCID 1.1 §6.1.4 ("the block should never exceed dwMaxCCIDMessageLength-10", lines 1566-1567) | commands::an_apdu_larger_than_the_message_length_minus_ten_is_refused_unsent [M5]; commands::an_apdu_of_exactly_the_message_length_minus_ten_is_sent |
| [ok] | A response larger than the caller's buffer is `ResponseTooLarge`; a scratch buffer too small for the command is `BufferTooSmall` | none (no allocation) | commands::a_response_larger_than_the_callers_buffer_is_an_error [M16]; commands::a_scratch_buffer_too_small_for_the_command_is_reported [M45] |
| [ok] | Extended level, command fits one message: `wLevelParameter` 0000h | CCID 1.1 §6.1.4 (1596-1612) | commands::an_extended_command_that_fits_one_message_uses_level_0000 |
| [ok] | Extended level, command too large: `XfrBlock`s with `wLevelParameter` 0001h, 0003h, ..., 0002h, a fresh `bSeq` each, the reader answering 10h to each but the last | CCID 1.1 §6.1.4 (1596-1620), §6.2.1 (2793-2810), §7.3 T=0 case 4 chain example (3860-3905) | commands::an_extended_command_larger_than_one_message_goes_out_in_chained_blocks [M7, M12]; commands::a_chained_command_block_answered_with_data_is_refused [M21] |
| [ok] | The block size is also limited by the scratch buffer | none (no allocation) | commands::the_block_size_is_also_limited_by_the_scratch_buffer [M27, M12] |
| [ok] | A response in several `DataBlock`s (01h, 03h, ..., 02h) is joined, an empty `XfrBlock` with 0010h asking for each next one; an empty continuing block and a continuation without a beginning are refused | CCID 1.1 §6.1.4 (1610-1612), §6.2.1 (2793-2810), §7.3 (3908-3960) | commands::a_response_in_several_blocks_is_joined [M13, M22]; commands::an_empty_continuing_response_block_is_refused [M23]; commands::a_continuation_without_a_beginning_is_refused [M25] |
| [ok] | Below extended level `bChainParameter` is RFU and ignored | CCID 1.1 §6.2.1 (lines 2790-2792) | commands::bchainparameter_is_ignored_below_extended_level [M26] |

## Optional pipes

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | ABORT: control request (`wValue` = `bSeq` high, `bSlot` low), then Bulk-OUT Abort with the same slot and a fresh `bSeq`, then Bulk-IN until the matching `SlotStatus`, discarding other answers | CCID 1.1 §5.3.1 (1219-1269), §6.1.13 (2642-2671) | commands::abort_sends_the_control_request_then_the_bulk_abort_and_waits_for_the_slot_status [M17, M28, M29] |
| [ok] | A response the reader cut short ("interrupted") while an ABORT is pending is discarded, not reported | CCID 1.1 §5.3.1 (host discards responses until the matching `SlotStatus`), §6.2.7 | commands::an_interrupted_partial_response_during_an_abort_is_discarded [M46] |
| [ok] | An ABORT never acknowledged within four other messages is `AbortNotAcknowledged` | CCID 1.1 §5.3.1; the bound is this crate's | commands::an_abort_that_is_never_acknowledged_is_an_error [M29] |
| [ok] | An Interrupt-IN message is read and parsed; no event is `None` | CCID 1.1 §3.1.2, §6.3 | commands::an_interrupt_message_is_parsed_and_a_timeout_is_none [M39] |
| [ok] | Slot tracking: every slot starts empty; a `NotifySlotChange` sets each slot to its reported current state (bit 2n) and lists the slots whose changed bit (2n+1) is set, even when the state equals the tracked one (a replaced card); slots in the second byte are read; slots the reader lacks (`bMaxSlotIndex` plus one) are ignored; a timeout or an unparsable message changes nothing | CCID 1.1 §3.1.2, §5.2.3 (1137-1194), §6.3.1 (3175-3223: all slots presumed empty, state bit then changed bit) | commands::every_slot_starts_empty_and_a_notification_sets_each_to_its_reported_state [M56, M68]; commands::a_card_replaced_between_messages_is_a_change_although_the_state_is_the_same [M57]; commands::slots_beyond_the_first_byte_are_tracked_and_slots_the_reader_lacks_are_ignored [M68]; commands::a_timeout_changes_nothing_and_a_message_that_does_not_parse_changes_nothing |
| [ok] | `HardwareError` is reported with its slot, `bSeq` and raw code; the overcurrent bit (01h) marks the slot, which stays marked until its changed bit is set in a `NotifySlotChange` or the host powers the slot on again successfully. The mark and its clearing are this crate's reading of "the CCID will deactivate the slot" (the spec states no host rule); other code bits mark nothing | CCID 1.1 §6.3.2 (3224-3256) | commands::an_overcurrent_error_marks_the_slot_until_its_card_changes [M58, M59]; commands::a_hardware_error_without_the_overcurrent_bit_is_reported_but_marks_nothing [M60]; commands::powering_the_slot_on_again_clears_its_overcurrent_mark [M61]; commands::a_failed_power_on_keeps_the_overcurrent_mark [M62] |

## Other commands

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `GetParameters` (6Ch) is answered by `Parameters` (82h); the T=0 (5 byte) or T=1 (7 byte) structure comes back as `Some`, a `dwLength` of 0 as `None` | CCID 1.1 §6.1.5 (1661-1697), §6.2.3 (2863-3008) | commands::get_parameters_returns_the_t1_structure, commands::get_parameters_returns_the_t0_structure_and_none_without_one [M48] |
| [ok] | `ResetParameters` (6Dh) returns the defaults it reports; a reader without it answers "Command Not Supported" (`bmCommandStatus` 1, `bError` 00h, `dwLength` 0), which is `CommandFailed` | CCID 1.1 §6.1.6 (1698-1733), §6.2.3 (2873-2876) | commands::reset_parameters_sends_6dh_and_returns_the_defaults [M55]; commands::a_reader_without_reset_parameters_answers_command_not_supported |
| [ok] | `SetParameters` (61h) sends `bProtocolNum` at offset 7 and the structure at offset 10 (`dwLength` 5 for T=0, 7 for T=1) and returns the structure the reader reports; a refused value is `CommandFailed` with `bError` the message offset of the first parameter in error | CCID 1.1 §6.1.7 (1734-1932), §6.2.3 (2878-2883) | commands::set_parameters_sends_the_structure_and_returns_what_the_reader_reports [M49]; commands::a_refused_parameter_carries_the_offset_of_the_offending_one |
| [ok] | `Escape` (6Bh) sends `abData` untouched and copies the answer's `abData` (83h) untouched; a command above `dwMaxCCIDMessageLength` minus 10 is refused unsent and consumes no `bSeq`; an answer larger than the buffer is `ResponseTooLarge`; a manufacturer `bError` is carried raw | CCID 1.1 §6.1.8 (1933-1971), §6.2.4 (3009-3026), §5.1 | commands::escape_sends_the_bytes_untouched_and_returns_the_answer_untouched [M52]; commands::an_escape_larger_than_the_message_length_minus_ten_is_refused_unsent [M50, M53]; commands::an_escape_answer_larger_than_the_buffer_is_an_error_not_a_truncation; commands::a_manufacturer_error_of_an_escape_is_carried_raw |
| [ok] | `IccClock` (6Eh) puts `bClockCommand` (00h restart, 01h stop) at offset 7 and reports `bClockStatus` and `bmICCStatus` of the `SlotStatus`; an ICC_MUTE failure is `CommandFailed` | CCID 1.1 §6.1.9 (1972-2015), §6.2.2 | commands::icc_clock_stops_and_restarts_and_reports_the_clock_state [M51, M54]; commands::a_clock_stop_on_a_card_that_is_not_there_is_a_failure |
| [ok] | These five commands share the slot echo, `bSeq` echo, response type check and time extension handling of the commands above (slot 1 here) | CCID 1.1 §3.1.3, §6.2.6 | commands::the_other_commands_follow_the_slot_and_seq_echo_and_the_type_check; commands::a_time_extension_is_followed_for_the_other_commands_too |
| [ok] | `T0APDU` (6Ah) sends `bmChanges`, `bClassGetResponse` and `bClassEnvelope` at offsets 7, 8, 9 and returns the `SlotStatus` state; a reader without it answers "Command Not Supported" (`CommandFailed`) | CCID 1.1 §6.1.10 (2016-2095), §6.2.2 | commands::t0_apdu_sends_the_change_bits_and_class_bytes_and_reports_the_slot_status [M65]; commands::t0_apdu_on_a_reader_without_it_is_command_not_supported |
| [ok] | `SetDataRateAndClockFrequency` (73h, `dwLength` 8) sends `dwClockFrequency` at offset 10 and `dwDataRate` at 14 and returns what the `DataRateAndClockFrequency` (84h) reports, which may differ from the request; a failure is `CommandFailed` | CCID 1.1 §6.1.14 (2672-2711), §6.2.5 (3027-3064) | commands::set_data_rate_sends_both_values_and_returns_what_the_reader_uses [M66, M67]; commands::set_data_rate_on_a_reader_without_it_is_command_not_supported |
| [ok] | A refused `SetParameters` (`bmCommandStatus` 1) that carries a structure is `ParametersRefused` with the offset in `bError` and the unchanged settings in `current`; without a structure it stays `CommandFailed`; other commands' failures never become `ParametersRefused` | CCID 1.1 §6.2.3 (2878-2883, 2873-2876) | commands::a_refused_parameter_carries_the_offset_of_the_offending_one [M64]; commands::a_set_parameters_without_a_structure_in_the_failure_stays_command_failed; commands::only_set_parameters_surfaces_the_settings_of_a_failure [M63] |

## Class requests with a data stage

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `bNumClockSupported` (offset 18) and `bNumDataRatesSupported` (offset 27) are carried in `ReaderInfo` | CCID 1.1 §5.1 (via `usb-descriptors`) | commands::the_descriptor_counts_reach_reader_info [M80] |
| [ok] | `GET_CLOCK_FREQUENCIES`: control-IN setup `bmRequestType` A1h (10100001b), `bRequest` 02h, `wValue` 0000h, `wIndex` the interface, `wLength` = `bNumClockSupported` * 4; the data stage is an array of double-words in kHz | CCID 1.1 §5.3 Table 5.3-1, §5.3.2 (1270-1285) | commands::get_clock_frequencies_sends_the_class_request_and_decodes_the_dwords [M70, M71, M77] |
| [ok] | `GET_DATA_RATES`: as above with `bRequest` 03h, `wLength` = `bNumDataRatesSupported` * 4; the array is in bps; the interface number goes in `wIndex` (tested with interface 1) | CCID 1.1 §5.3 Table 5.3-1, §5.3.3 (1286-1305) | commands::get_data_rates_sends_request_03h_with_the_interface_and_length [M69, M72] |
| [unread] | The double-words are decoded little endian. CCID 1.1 §5.3.2/§5.3.3 say only "array of double-words" and name no byte order; little endian is USB 2.0 §8.1 for "descriptors, requests, and responses", applied here by inference | USB 2.0 §8.1 (usb-20-specification line 10860); CCID 1.1 §5.3.2 | commands::get_clock_frequencies_sends_the_class_request_and_decodes_the_dwords [M73] |
| [ok] | A count of 00h means the request "does not have to support" it: nothing is sent and the result is `ListNotAdvertised` | CCID 1.1 §5.3.2 (1276), §5.3.3 (1292) | commands::a_list_the_descriptor_does_not_advertise_is_not_requested [M74] |
| [ok] | An output array shorter than the announced count and a scratch buffer shorter than `wLength` are refused unsent (no truncation, no allocation) | none (no allocation) | commands::an_output_array_shorter_than_the_announced_count_is_refused_unsent [M75]; commands::a_scratch_buffer_too_small_for_the_data_stage_is_refused_unsent [M79] |
| [ok] | A data stage that is not a whole number of double-words is `ListLength`; a backend count above `wLength` is `TransportLength`; the backend's own error (a stall) is carried through unchanged | CCID 1.1 §5.3.2, §5.3.3 ("array of double-words"); the other two are this crate's | commands::a_data_stage_that_is_not_whole_dwords_is_an_error [M76]; commands::a_backend_that_claims_more_than_wlength_is_refused [M78]; commands::a_stalled_list_request_is_carried_through_unchanged |
| [unread] | A reader that sends fewer whole double-words than announced yields fewer entries. CCID 1.1 states no rule for a short data stage (USB 2.0 §9.3.5 lets a device send less); the tolerance is this crate's | none | commands::a_reader_that_sends_fewer_whole_dwords_yields_fewer_entries |

## Not done

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | A real USB backend (rusb or nusb): a separate crate that implements `UsbBulk` for one claimed interface | none | none: this crate takes no USB library |
| [open] | TPDU and character level readers: a T=0 / T=1 engine (character framing, procedure bytes, block waiting time, `bBWI`) | ISO/IEC 7816-3:2006 §6.3, §7, §10, §11; CCID 1.1 §3.2.1, §3.2.3, §7.2, §7.4 | none: refused with `UnsupportedExchangeLevel` |
| [open] | ATR parsing in this crate: `apdu_core::Atr` now parses the structure (interface bytes, historical bytes, offered protocols, `TCK`), but `power_on` still returns the bytes untouched and nothing here calls it | ISO/IEC 7816-3:2006 §8 | none |
| [open] | PIN pad `PC_to_RDR_Secure` and `PC_to_RDR_Mechanical` commands | CCID 1.1 §6.1.11 (2096-2583), §6.1.12 (2584-2641), §8 | none: `ccid-proto` encodes them, this crate does not send them |
| [open] | ICCD readers (the control-transfer protocols and the bulk variant) | ICCD 1.0 (read for `usb-descriptors` only) | none: refused with `IccdInterface` |
| [open] | Queuing: `bMaxCCIDBusySlots` above 1 allows several commands in flight on different slots; this crate has one in flight | CCID 1.1 §3.1.3 (lines 536-560), §7.1 (3265-3339) | none |
| [open] | Whether the host should follow a Bulk-OUT message that is a multiple of `wMaxPacketSize` with a ZLP: USB 2.0 §5.8.3 only defines when a bulk transfer is complete and CCID 1.1 does not ask for it, so no obligation is found; the backend decides (nothing to test here) | USB 2.0 §5.8.3 (usb-20-specification.txt from line 3655); CCID 1.1 §3.1.3 | none |
| [open] | The `CMD_NOT_ABORTED` error that the Abort command's error table names: its numeric code is in neither that table nor Table 6.2-2 (checked in the `pdftotext -raw` text), so it cannot be mapped; any failure is carried raw | CCID 1.1 §6.1.13 (2660-2671) | commands::an_abort_answered_with_a_failure_carries_the_raw_error [M47] (the carrying only) |
| [open] | A trace from a real reader: every byte string here is constructed, and no reader's behaviour (extension counts, chain answers, ZLP handling) has been observed | none | none |
| [open] | UNVERIFIED expectation, not a fact: a CCID reader may already be claimed by an operating-system smart-card driver (for example the PC/SC stack), so exclusive USB access may not be possible without replacing or detaching that driver. Nothing in the corpus says so; it has not been tried. A backend crate would have to find out | none (CCID 1.1 is silent) | none |
