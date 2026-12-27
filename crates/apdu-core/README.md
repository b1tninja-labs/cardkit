# apdu-core

Short and extended APDU framing, status-word classification, command chaining and GET RESPONSE for smart-card
work. No I/O, no dependencies, no allocation, `unsafe` forbidden by the workspace lint table. Specified by the
`apdu-core` row of `docs/design/layers.md`; the status of every obligation is in `ROADMAP.md`.

- `#![no_std]`. Parsing borrows from the input slice. Encoding writes into a caller-supplied `&mut [u8]` and
  returns the number of bytes written, or an `Error`; nothing is written unless the whole APDU fits.
- It does not transmit, does not follow `61xx` or `6Cxx`, and has no PIV names. Those belong to `apdu-exchange`
  and `piv-model`.
- Sources: SP 800-73-5 Part 2 and CCID 1.1 were read, and ISO/IEC 7816-4:2005 and ISO/IEC 7816-3:2006 through the
  `primarysource` ISO collection (7816-4 has later editions; which is current is not recorded). Anchors name the
  edition, `ISO/IEC 7816-4:2005 §x`. 7816-4 was re-read row by row on 2026-12-15; see "Corrections from ISO/IEC 7816".

## Public API (names)

- Command: `Command`, `Form`, `HEADER_LEN`, `SHORT_MAX_LC`, `SHORT_MAX_LE`, `EXTENDED_MAX_LC`, `EXTENDED_MAX_LE`;
  methods `Command::{new, with_data, with_le, natural_form, encoded_len, encode_into, parse}`.
- Response: `Response` with `Response::parse`.
- Status: `StatusWord` (`new`, `sw1`, `sw2`, `to_bytes`, `is_success`, `class`, `SUCCESS`) and `StatusClass`
  (`Success`, `MoreData`, `Warning`, `Counter`, `ExecutionError`, `WrongLength`, `CheckingError`, `Unclassified`).
- Chaining: `CHAINING_BIT`, `set_chaining`, `clear_chaining`, `is_chaining`, `Fragmenter` (`new`,
  `with_chunk_len`), `DEFAULT_CHUNK_LEN`, `MAX_CHUNK_LEN`.
- GET RESPONSE and re-issue after `6Cxx`: `GET_RESPONSE_INS`, `get_response`, `get_response_for`, `reissue_with_exact_le`.
- EF.DIR: `EfDir`, `DirEntry`, `ApplicationTemplate`, `AppSelection`, `SelectionError`, `DirError`, `select_by_df_name`, `select_path` (`PathSelects`, `PathTarget`, `PathError`), `read_dir_atr`, the `TAG_APPLICATION_*`, `TAG_FILE_REFERENCE`, `TAG_COMMAND_APDU` and `TAG_URL` constants.
- ENVELOPE: `ENVELOPE_INS_APDU`, `ENVELOPE_INS_BER_TLV`, `EnvelopeKind`, `envelope`, `EnvelopeSplitter`, `MAX_SEGMENT_LEN`.
- The card side of logical channels (`channel_card.rs`): `CardChannels` (`new`, `check`, `is_open`, `get`, `get_mut`, `open_by_select`, `manage`, `reset`), `ChannelAnswer`, `channel_capability_bits`, `on_basic_channel`.
- MANAGE CHANNEL (`channel.rs`): `ManageChannel` (`from_p1_p2`, `command`), `assigned_channel`, `is_completed`,
  `ChannelError`, `MANAGE_CHANNEL_INS`, `MAX_CHANNEL`.
- Class byte and INS: `Class` (`decode`, `encode`, `chaining`, `channel`, `is_interindustry`), `SecureMessaging`,
  `try_set_chaining`, `try_clear_chaining`, `ins_is_valid`.
- Status words, beyond the classes: `StatusWord::validity` with `Validity`, and the named values `WRONG_LENGTH`,
  `LAST_COMMAND_OF_CHAIN_EXPECTED`, `COMMAND_CHAINING_NOT_SUPPORTED`, `WRONG_PARAMETERS_P1_P2`,
  `INSTRUCTION_NOT_SUPPORTED`, `CLASS_NOT_SUPPORTED`, `NO_PRECISE_DIAGNOSIS`.
- Historical bytes: `Historical` (`parse`, `category`, `objects`, `status_indicator`, `dir_data_reference`,
  `card_capabilities`, `capability_tables`, `card_service_data`), `Category`, `CompactObject`, `ObjectKind`, `StatusIndicator`,
  `CardCapabilities` (with `channel_assignment`, `max_channels`, `channel_support`), `ChannelAssignment`, `MaxChannels`, `ChannelSupport`, `StatedCapabilities`, `CapabilityTables`,
  `SelectionMethods`, `DataCodingByte`, `WriteBehaviour`, `CardServiceData`, `DirAtrAccess`, `HistoricalError`.
- INS and specific status words: `Instruction` (`ALL`, `ins_codes`, `defined_in`, `from_ins`, `for_command`), `DefinedIn`,
  `InsKind`, `ins_kind`, `ins_data_is_ber_tlv`; `Specific` (`status_word`), `StatusWord::specific`,
  `StatusWord::response_data_allowed`.
- T=1 framing, in the module `t1` (`apdu_core::t1`, not re-exported flat): `Block` (`parse`, `encode_into`, `encoded_len`), `Pcb` (`from_byte`, `to_byte`),
  `SKind`, `RCode`, `Edc`, `lrc`, `crc16`, `nad`, `sad`, `dad`, `BlockError`, `Params` (`DEFAULT`, `from_atr`, `from_bytes`, `cwt_etu`), `ParamsError`,
  `MAX_INF_LEN`, `PROLOGUE_LEN`, `MAX_BLOCK_LEN_LRC`, `MAX_BLOCK_LEN_CRC`, `DEFAULT_IFS`, `DEFAULT_BWI`, `DEFAULT_CWI`, `NAD_INVALID`.
- Fi, Di and timing (`atr.rs`): `Fi` (`from_bits`, `value`, `f_max_khz`), `Di`, `FiDi` (`from_byte`, `to_byte`, `etu`, `etus`, `bit_rate`, `cwt`, `bwt`, `bgt`, `DEFAULT`),
  `FiDiError`, `ClockCycles` (`floor`, `ceil`, `nanos_ceil`, `reduced`), `TimingError`, `Atr::fi_di`.
- Guard time, clock, `TA2`, `TC2`, SPU (`atr.rs`): `FiDi::{guard_time, t1_character_guard_time, t0_waiting_time, t0_command_delay_at_d64}`,
  `Atr::{guard_time, t1_character_guard_time, starting_parameters, waiting_integer, spu_use}`, `StartingParameters`, `SpuUse`,
  `Fi::check_clock`, `ClockPhase`, `ClockError`, `CLOCK_MIN_HZ`, `CLOCK_ACTIVATION_MAX_HZ`.
- BER-TLV and file control parameters (`tlv.rs`, `fcp.rs`): `tlv_objects`, `TlvObjects::with_ff_tags`, `Tlv`, `TlvError`, `FileControlParameters` (`new`, `from_template`, `object`,
  `file_descriptor`, `life_cycle`), `FileDescriptor` (tag `82` with its data coding byte), `FileDescriptorByte`, `FileType`, `EfCategory`, `EfStructure`,
  `LifeCycle` (Table 13), `FcpError`.
- Initial data string and EF.ATR (`initial.rs`, `ef_atr.rs`): `InitialAccess` (`from_value`, `command`), `InitialAccessError`, `EfAtr`, `Tlv::to_compact`,
  `EF_ATR_PATH`, `EF_DIR_PATH`, `EF_DIR_SHORT_ID`; `CompactObject::country_indicator` with `CountryIndicator`; `StatusIndicator::life_cycle`.
- PPS (`pps.rs`): `Pps` (`new`, `request`, `parse`, `encode`, `accepts`, `fi_di`, `pps0`, `pps1` to `pps3`), `Negotiated`, `PpsError`, `ExchangeError`, `PPSS`, `MAX_PPS_LEN`.
- `Error`: `DataTooLong`, `LeOutOfRange`, `BufferTooSmall`, `CommandTooShort`, `BadCommandLength`,
  `ResponseTooShort`, `InvalidChunkLen`.

```rust
use apdu_core::{Command, Form, Fragmenter};

let data = [0u8; 300];
let cmd = Command::new(0x00, 0x87, 0x07, 0x9A).with_data(&data).with_le(256);
let mut out = [0u8; 300];
let mut sizes = [0usize; 2];
for (i, part) in Fragmenter::new(cmd).enumerate() {
    sizes[i] = part.encode_into(Form::Short, &mut out).unwrap();
}
// CLA 10 + 255 data, then CLA 00 + 45 data + Le 00
assert_eq!(sizes, [5 + 255, 5 + 45 + 1]);
```

- The Answer-to-Reset writer: `AtrSpec` (`DEFAULT`, `encode_into`), `AtrGroup`, `AtrWriteError`.

## Deviations from the layers notes

1. **"no_std + alloc possible" is `no_std`, no alloc.** The notes' crate map left `alloc` open; the brief fixed it.
   Payloads are `&[u8]` borrowed from the input.
2. **`Le` is a byte count, not the wire value.** `Command::le` is `Option<u32>` holding 1..=65536; `Some(256)`
   encodes as `00` in the short form and `Some(65536)` as `0000` in the extended form. `Some(0)` is
   `LeOutOfRange`, not "256".
3. **The form is chosen by the caller.** `encode_into` takes a `Form`; `natural_form` picks the shortest that
   fits. `parse` returns the form alongside the command. A header-only command is the same bytes in both forms
   and parses as `Short`.
4. **`61xx` and `6Cxx` keep the raw SW2.** `MoreData { available }` and `WrongLength { exact_le }` store the byte
   as received, so `0` means 256 (and for `61 00`, "256 or more", as SP 800-73-5 Part 2 Appendix A.6 Table 25
   words it). `get_response_for` converts it to a Le.
5. **Warnings, execution errors and checking errors keep SW1 and SW2** (`Warning { sw1, sw2 }`, ...), not a
   second enum of ISO sub-meanings. Only `63Cx` is split out, as `Counter`.
6. **The chaining helpers are plain bit operations on CLA.** `set_chaining`, `clear_chaining` and `is_chaining` do
   not check the class range. In ISO/IEC 7816-4:2005 §5.1.1 bit 5 is the chaining flag in `00` to `1F` and `40` to
   `7F`; it is reserved in `20` to `3F` and application-defined in the proprietary `80` to `FE`.
   `try_set_chaining` and `try_clear_chaining` return `None` outside the two interindustry ranges.
7. **Fragmenter chunks are short-form.** The chunk length is 1..=255; a longer chunk would need the extended
   form, which is what extended APDUs are for. A chunk length of 0 is `InvalidChunkLen`.
8. **The notes list "6C" under "SW classification" with "63Cx retry helper".** There is no retry helper: `63Cx` is
   a `Counter`, and what the counter counts is the PIV layer's reading.

## Two printed lengths of the standard are wrong

SP 800-73-5 Part 2 Appendix A.1 Table 22, command 2 prints Lc `0C` over a 20-byte data field (`7C 12 82 10` and
16 bytes), and A.2 Table 23, command 2 prints Lc `18` over a 40-byte data field (the `7C` length byte `24` is
also 2 short of the 38 its content has). Both pages were read from the layout text and from `pdftotext -raw`.
`Command::parse` rejects the commands as printed (`BadCommandLength`) and accepts them with Lc `14` and `28`; the
tests `sp800_73_vectors::table_22_second_command_printed_lc_does_not_match_its_data` and
`..::table_23_second_command_printed_lc_does_not_match_its_data` record it.

## Mutations

`M19` to `M37` belong to `src/t1.rs` and are caught by `tests/t1_blocks.rs`; `M38` to `M50` belong to the ISO/IEC
7816-4 re-read (`src/class.rs`, `src/status.rs`, `src/get_response.rs`, `src/envelope.rs`, `src/historical.rs`) and are caught
by `tests/iso7816_4.rs`; `M70` to `M86` belong to the Table 4, Table 6 and Tables 85 to 88 work (`src/ins.rs`,
`src/specific.rs`, `src/historical.rs`) and are caught by `tests/iso7816_4_tables.rs`. Another branch numbers `M51` onward for the
Answer-to-Reset; the ids `M51` to `M69` are not used here.

Each was applied, the changed line printed, the tests run and the file restored from a copy outside the repository
(restore verified with `diff`). Tests that failed are in the roadmap's Test cells.

| Id | Change | Caught by |
|---|---|---|
| M1 | short Lc byte written from Le (positions of Lc and Le crossed) | `command_forms::short_case_3_data_only`, `short_case_4_lc_then_data_then_le`, `lc_255_fits_short_and_256_does_not` |
| M2 | short Le `00` decoded as 0 instead of 256 | `command_forms::le_256_is_wire_00_in_short_form`, `command::tests::short_le_and_extended_le_decode_zero_as_the_maximum` |
| M3 | `CHAINING_BIT` 0x10 changed to 0x20 | `chaining::chaining_bit_is_0x10_and_the_helpers_use_it`, `secure_messaging_class_keeps_its_other_bits` |
| M4 | the last chunk is dropped (`return None` on the last) | `chaining::payload_700_is_255_255_190`, `exactly_255_bytes_is_one_unchained_command`, `chunk_length_is_configurable` |
| M5 | `SHORT_MAX_LC` 255 changed to 256 | `command_forms::lc_255_fits_short_and_256_does_not`, `a_256_byte_payload_goes_extended_with_lc_0100` |
| M6 | SW1 and SW2 swapped when splitting a response | `response_status::response_of_exactly_two_bytes_has_no_data`, `status_is_the_trailing_two_bytes` |
| M7 | `63Cx` counter taken from the high nibble | `response_status::classification_table`, `status::tests::counter_is_checked_before_the_generic_63_warning` |
| M8 | Le kept on non-final chunks | `chaining::payload_256_is_255_then_1`, `payload_700_is_255_255_190` |
| M9 | extended Le `0000` decoded as 0 instead of 65536 | `command_forms::le_65536_is_wire_0000_in_extended_form` |
| M10 | GET RESPONSE INS `C0` changed to `C2` | `response_status::get_response_builds_00_c0_00_00_le` |
| M11 | extended Lc written little endian | `command_forms::extended_lc_is_big_endian`, `extended_case_3_data_only` |
| M12 | last-chunk test `<=` changed to `<` (empty trailing chunk) | `chaining::exactly_510_bytes_has_no_empty_trailing_chunk`, `exactly_255_bytes_is_one_unchained_command` |
| M13 | the short-Lc-zero arm of `Command::parse` removed | `command_forms::parse_rejects_malformed_input` |
| M14 | an extended case 3E parsed with `Form::Short` | `command_forms::parse_every_extended_case`, `parse_ambiguity_resolved_by_first_body_byte`, `encode_then_parse_agrees_on_every_form_and_case` |
| M15 | `63xx` no longer a warning (`62` only) | `response_status::classification_table`, `status::tests::counter_is_checked_before_the_generic_63_warning` |
| M16 | `6Cxx` exact Le off by one | `response_status::classification_table` |
| M17 | the extended-Lc-zero check removed | `command_forms::parse_rejects_extended_lc_zero_even_when_the_rest_looks_like_a_case_4e` |
| M18 | a command shorter than 4 bytes reports `BadCommandLength` | `command_forms::parse_rejects_malformed_input` |
| M19 | `lrc` starts from `FF` instead of `00` | `t1_blocks::lrc_is_the_exclusive_or_and_a_whole_block_xors_to_zero`, `i_block_with_a_select_header_encodes_to_the_hand_computed_bytes`, `s_and_r_blocks_encode_to_the_hand_computed_bytes` |
| M20 | I-block N(S) written at bit 6 instead of bit 7 | `t1_blocks::i_block_pcb_is_ns_at_bit_7_and_m_at_bit_6`, `every_valid_pcb_byte_round_trips` |
| M21 | R-block N(R) written at bit 4 instead of bit 5 | `t1_blocks::r_block_pcb_is_10_then_zero_then_nr_then_the_code`, `s_and_r_blocks_encode_to_the_hand_computed_bytes` |
| M22 | S-block response bit written at bit 5 instead of bit 6 | `t1_blocks::s_block_pcb_is_11_then_the_response_bit_then_the_function` |
| M23 | I-block PCB reserved bits checked on bits 4 to 1 only | `t1_blocks::reserved_and_deprecated_pcb_encodings_are_invalid`, `every_valid_pcb_byte_round_trips` |
| M24 | block length check `declared != available` loosened to `declared > available` | `t1_blocks::parse_rejects_each_broken_block_with_its_own_error` |
| M25 | the LRC is not checked on parse | `t1_blocks::parse_rejects_each_broken_block_with_its_own_error`, `a_corrupted_pcb_reads_as_an_lrc_error_not_an_unknown_encoding` |
| M26 | LEN `FF` check moved to `FE` | `t1_blocks::parse_rejects_each_broken_block_with_its_own_error`, `the_largest_block_is_254_bytes_of_information_in_258` |
| M27 | NAD `FF` accepted on parse | `t1_blocks::parse_rejects_each_broken_block_with_its_own_error` |
| M28 | an R-block may carry information | `t1_blocks::parse_rejects_each_broken_block_with_its_own_error`, `encode_refuses_nad_ff_and_information_that_does_not_fit_the_type` |
| M29 | BWI and CWI nibbles of `TB3` swapped | `t1_blocks::bwi_is_the_high_nibble_and_cwi_the_low_nibble_of_tb3`, `ta3_tb3_tc3_set_ifsc_bwi_cwi_and_the_crc_bit`, `reserved_parameter_values_are_refused` |
| M30 | `DEFAULT_IFS` 31 | `t1_blocks::t1_offered_without_the_bytes_takes_the_defaults` |
| M31 | `cwt_etu` is `11 + 2 x CWI` | `t1_blocks::cwt_is_11_plus_two_to_the_cwi` |
| M32 | bit 1 of `TC3` read inverted | `t1_blocks::ta3_tb3_tc3_set_ifsc_bwi_cwi_and_the_crc_bit` |
| M33 | IFSC `FF` accepted | `t1_blocks::reserved_parameter_values_are_refused` |
| M34 | DAD written at bit 4 instead of bit 5 | `t1_blocks::nad_packs_sad_in_bits_1_to_3_and_dad_in_bits_5_to_7` |
| M35 | S(ABORT) function code 3 instead of 2 | `t1_blocks::s_block_pcb_is_11_then_the_response_bit_then_the_function`, `every_valid_pcb_byte_round_trips` |
| M36 | a reserved R-block nibble is classified `Other` | `t1_blocks::r_block_pcb_is_10_then_zero_then_nr_then_the_code`, `every_valid_pcb_byte_round_trips` |
| M37 | `sad` masks four bits instead of three | `t1_blocks::nad_packs_sad_in_bits_1_to_3_and_dad_in_bits_5_to_7` |
| M38 | further-interindustry channel `+ 4` changed to `+ 3` | `iso7816_4::table_3_further_interindustry_values`, `every_class_byte_round_trips`, `accessors_read_chaining_and_channel_only_in_the_interindustry_ranges` |
| M39 | secure-messaging bits read from `cla >> 1` instead of `cla >> 2` | `iso7816_4::table_2_first_interindustry_values`, `every_class_byte_round_trips` |
| M40 | `try_set_chaining` also accepts the reserved and proprietary ranges | `iso7816_4::checked_chaining_helpers_refuse_the_ranges_where_bit_5_is_not_a_flag` |
| M41 | `ins_is_valid` refuses `6X` only (`9X` accepted) | `iso7816_4::ins_6x_and_9x_are_invalid` |
| M42 | `6C` removed from the interindustry SW1 list of `validity` | `iso7816_4::validity_follows_the_interindustry_and_proprietary_lists` |
| M43 | `reissue_with_exact_le` maps SW2 `00` to 0 instead of 256 | `iso7816_4::a_6c_answer_reissues_the_same_command_with_sw2_as_le` |
| M44 | `ENVELOPE_INS_APDU` `C2` changed to `C3` | `iso7816_4::envelope_has_ins_c2_or_c3_and_p1_p2_zero`, `envelope_without_data_has_no_lc`, `the_splitter_cuts_at_255_bytes`, `an_extended_command_survives_the_envelope_round_trip` |
| M45 | `EnvelopeSplitter` segment length 255 becomes 256 (`min(segment_len + 1)`) | `iso7816_4::the_splitter_cuts_at_255_bytes`, `the_segment_length_is_configurable_within_1_to_255`, `an_extended_command_survives_the_envelope_round_trip` |
| M46 | status indicator of category `00` taken as the last two bytes (`checked_sub(2)`) | `iso7816_4::category_00_has_objects_then_a_three_byte_status_indicator`, `malformed_historical_bytes_each_have_their_own_error` |
| M47 | card capabilities: chaining read from bit 7 instead of bit 8 | `iso7816_4::card_capabilities_bits_are_chaining_at_bit_8_and_extended_lengths_at_bit_7` |
| M48 | compact header length taken from the high nibble | `iso7816_4::category_00_has_objects_then_a_three_byte_status_indicator`, `category_80_status_indicator_is_one_two_or_three_bytes`, `card_capabilities_bits_are_chaining_at_bit_8_and_extended_lengths_at_bit_7`, `historical_bytes_of_an_atr_parse`, `malformed_historical_bytes_each_have_their_own_error` |
| M49 | `60XX` made proprietary in `validity` | `iso7816_4::validity_follows_the_interindustry_and_proprietary_lists` |
| M50 | `6CFF` left out of the `WrongLength` arm (fell to `CheckingError`) | `iso7816_4::every_6c_answer_is_a_wrong_length_with_its_sw2`; **no earlier test failed**, a gap in `classification_table` closed by that test |
| M70 | `Instruction::EraseBinary` codes `0E 0F` changed to `0E 0D` | `iso7816_4_tables::table_4_names_every_listed_code_and_nothing_else`, `table_4_clause_for_each_command_follows_the_clause_headings`, `table_4_has_39_commands_and_51_codes_each_code_in_one_command` |
| M71 | `ins_data_is_ber_tlv` tests bit 2 instead of bit 1 | `iso7816_4_tables::odd_ins_values_ask_for_ber_tlv_data_fields` |
| M72 | APPEND RECORD clause `7.3.6` changed to `7.3.7` (the value of Table 4.1) | `iso7816_4_tables::table_4_clause_for_each_command_follows_the_clause_headings` |
| M73 | Table 6 `6283` and `6284` meanings swapped | `iso7816_4_tables::table_6_rows_read_as_the_raw_text_pairs_them`, `table_6_lists_nothing_but_these_values`, `the_62_block_is_not_shifted_by_one_row` |
| M74 | the `62` triggering range ends at `7F` instead of `80` | `iso7816_4_tables::table_6_lists_nothing_but_these_values`, `table_6_ranges_and_reserved_neighbours` |
| M75 | `63CX` counter taken from the high nibble of SW2 | `iso7816_4_tables::table_6_rows_read_as_the_raw_text_pairs_them`, `the_counter_row_carries_x` |
| M76 | `response_data_allowed` stops at `6E` instead of `6F` | `iso7816_4_tables::an_aborted_process_with_sw1_64_to_6f_has_no_response_data` |
| M77 | channel assignment bits swapped (card at bit 4, interface device at bit 5) | `iso7816_4_tables::table_88_channel_assignment_is_bit_5_by_the_card_and_bit_4_by_the_interface_device`, `the_tables_come_out_of_historical_bytes_by_header` |
| M78 | maximum channels `4y+2z+t+1` without the `+1` | `iso7816_4_tables::table_88_maximum_number_of_channels_is_4y_plus_2z_plus_t_plus_1`, `the_tables_come_out_of_historical_bytes_by_header` |
| M79 | `y = z = t = 1` test changed to `110` | `iso7816_4_tables::table_88_maximum_number_of_channels_is_4y_plus_2z_plus_t_plus_1` |
| M80 | data unit size read from three bits instead of four | `iso7816_4_tables::table_87_data_coding_byte` |
| M81 | card service data access `100` changed to `001` (READ BINARY) | `iso7816_4_tables::table_85_card_service_data` |
| M82 | write behaviour `10` and `11` swapped (OR and AND) | `iso7816_4_tables::table_87_data_coding_byte` |
| M83 | two-table capability object (`72`) loses its data coding byte | `iso7816_4_tables::the_tables_come_out_of_historical_bytes_by_header` |
| M84 | `card_without_mf` read from bit 2 instead of bit 1 | `iso7816_4_tables::table_85_card_service_data` |
| M85 | `Instruction::for_command` stops checking the class byte | `iso7816_4_tables::a_command_is_named_only_in_an_interindustry_class` |
| M86 | Table 6 `6883` and `6884` rows swapped | `iso7816_4_tables::the_named_status_words_agree_with_table_6`, `table_6_rows_read_as_the_raw_text_pairs_them`, `table_6_lists_nothing_but_these_values` |

### The Answer-to-Reset writer

Ids `M540` to `M559`, `M578` and `M579` (run with `-p piv-applet --test e2e`), each applied once to `src/atr_write.rs` by a script that checked the replaced text occurs once, run with
`cargo test -p apdu-core --test atr_write --no-fail-fast`, and the original bytes written back; every mutation compiled.

| Id | Mutation | Caught by |
|---|---|---|
| M540 | any `TS` accepted | `atr_write::a_structure_that_cannot_be_encoded_is_refused_and_nothing_is_written` |
| M541 | 16 historical bytes accepted | the same test |
| M542 | bytes after `TD1` accepted without it | the same test |
| M543 | type 16 accepted | the same test |
| M544 | types out of order accepted | the same test |
| M545 | T=15 in `TD1` accepted | the same test |
| M546 | `TA1` not checked | `atr_write::a_reserved_value_of_a_global_byte_is_refused` |
| M547 | only bit 6 of `TA2` checked | the same test |
| M548 | `TC2` `00` accepted | the same test |
| M549 | class indicator not checked | the same test |
| M550 | SPU byte not checked | the same test |
| M551 | `TC` for T=15 accepted | the same test |
| M552 | a second `TA` for T=15 accepted | the same test |
| M553 | `TC` announced as `TB` | `atr_write::the_td_chain_and_tck_are_computed` and the sweep |
| M554 | `TD` never announces a further `TD` | the chain, `TCK`, length and sweep tests |
| M555 | `TD` carries only the low bit of its type | the chain test and the sweep |
| M556 | `TCK` due only by `TD1` | the chain, `TCK` and sweep tests |
| M557 | `TCK` computed from `TS` | the chain, `TCK`, length and sweep tests |
| M558 | `K` not put in `T0` | the chain test and the sweep |
| M559 | an overlong Answer-to-Reset is cut instead of refused | the length test and the sweep |
| M578 | `TC1` not announced | the chain test and the sweep |
| M612 | `TA2` naming T=15 written | `atr_write::a_ta2_naming_t15_is_refused_and_one_naming_a_type_not_offered_is_written` |
| M614 | a descent to T=0 accepted | `atr_write::t0_after_t1_is_out_of_order` |
| M615 | a `TB` in a second T=15 group accepted | `atr_write::every_undefined_byte_after_t15_is_refused` |
| M616 | `TC` refused only in the first T=15 group | the same test |
| M617 | a `TB` of `40` to `7F` after T=15 accepted | the same test |
| M579 | `TC` written before `TB` | `piv-applet`: `e2e::the_atrs_of_the_flows_are_the_bytes_worked_by_hand`, `a_tpdu_t1_reader_completes_the_flow_with_ifsc_32_and_254_and_with_crc` |

### Fi, Di, waiting times and PPS

Ids `MF1` to `MF20` (not numbered from `M51`, to stay clear of the work that edits the other modules at the same time). Applied once each, the changed line
printed, `cargo test --no-fail-fast -p apdu-core --lib --test fidi_pps` run, the file restored from a copy outside the repository.

| Id | Mutation | Caught by |
|---|---|---|
| MF1 | `Fi` code 1001 gives 558 | `fidi_pps::table_7_gives_fi_and_f_max_for_every_code`, `fi_reads_the_high_nibble_and_di_the_low_one`, and six more |
| MF2 | `Di` codes 1000 and 1001 swapped (12 and 20) | `fidi_pps::table_8_gives_di_for_every_code`, `every_valid_byte_round_trips_to_a_byte_with_the_same_values`, `fi_reads_the_high_nibble_and_di_the_low_one`, `bgt_is_22_etu` |
| MF3 | `f (max.)` of code 1010 is 7 MHz, not 7,5 | `fidi_pps::table_7_gives_fi_and_f_max_for_every_code` (the only test that reads `f (max.)`) |
| MF4 | `Fi` decoded from the whole byte, not its high nibble | `fidi_pps::fi_reads_the_high_nibble_and_di_the_low_one`, `reserved_codes_are_refused_and_fi_is_reported_first`, and ten more |
| MF5 | `CWT` as `11 + 2 x CWI` | `fidi_pps::cwt_is_11_plus_two_to_the_cwi_etu` |
| MF6 | second term of `BWT` uses `Fi`, not `Fd` | `fidi_pps::bwt_uses_the_negotiated_f_for_the_etu_but_the_default_fd_for_the_second_term` |
| MF7 | etu term of `BWT` uses `Fd`, not `F` | the same test |
| MF8 | `BGT` of 11 etu | `fidi_pps::bgt_is_22_etu` |
| MF9 | BWI limit 15, not 9 | `fidi_pps::bwt_is_11_etu_plus_two_to_the_bwi_times_960_times_fd_over_f` |
| MF10 | `PCK` computed without `PPSS` in `encode` | `fidi_pps::a_request_with_pps1_encodes_ppss_pps0_pps1_pck`, `parse_inverts_encode`, `the_presence_bits_are_5_6_7_for_pps1_pps2_pps3`, `pps::tests::a_frame_without_options_is_three_bytes` |
| MF11 | the check in `parse` leaves `PPSS` out of the exclusive-or | `fidi_pps::parse_inverts_encode`, `parse_refuses_each_broken_frame_with_its_own_error`, `pps1_decodes_as_ta1_and_absent_means_fd_dd` |
| MF12 | bit 8 of `PPS0` not refused | `fidi_pps::parse_refuses_each_broken_frame_with_its_own_error` |
| MF13 | a byte the request did not carry accepted in the response | `fidi_pps::a_response_that_changes_or_adds_something_is_refused` |
| MF14 | an echoed byte that differs accepted | the same test |
| MF15 | a different type in the response accepted | the same test |
| MF16 | `PPS2` presence bit moved to bit 7 | `fidi_pps::the_presence_bits_are_5_6_7_for_pps1_pps2_pps3`, `parse_inverts_encode` |
| MF17 | `nanos_ceil` rounds down | `fidi_pps::bwt_in_time_at_a_clock` |
| MF18 | `ClockCycles::ceil` rounds down | `fidi_pps::the_etu_is_f_over_d_and_the_bit_rate_its_inverse` |
| MF19 | `bit_rate` is `f F / D` | the same test |
| MF20 | `parse` refuses a `PPS0` of type 15 (`ReservedBit`) | `fidi_pps::a_pps0_with_type_15_is_accepted_like_any_other_type`, `parse_inverts_encode` |

One mutation was dropped: an edit that left the line unchanged (it matched nothing), so it is not counted.

## Corrections from ISO/IEC 7816

Read against ISO/IEC 7816-4:2005 (a local copy of the ISO text; later editions exist and the current one is
not recorded):

- **`66xx` is an execution error.** Figure 1 of §5.1.3 groups `64XX` to `66XX` as execution errors and `67XX`
  to `6FXX` as checking errors; the status word class had `66xx` as unclassified. Fixed, with
  `response_status::sw1_66_is_an_execution_error_with_the_rest_of_64_to_66` and the `0x6600` row of
  `classification_table`, which both failed on the old code. Found by a review pass that wrote the failing test
  first; the clause was read again before the code was changed.
- **The class-byte limit of the chaining helpers was misdescribed.** The doc comment on `CHAINING_BIT`, this README
  and the roadmap said bit 5 is chaining only in `0x` to `3x` and belongs to the channel and secure-messaging
  field in `4x` to `7x`. §5.1.1 Table 3 says bit 5 is the chaining flag in `40` to `7F` too (bit 6 is secure
  messaging, bits 4 to 1 the channel). Documentation only; behaviour unchanged. No test can fail on a comment.
- **A test gap in the zero extended Lc.** With the check removed (mutation `M17`) every existing test still passed,
  because none had `00 00 00` and two more bytes. Added
  `command_forms::parse_rejects_extended_lc_zero_even_when_the_rest_looks_like_a_case_4e` (ISO/IEC 7816-3:2006
  §12.1.3: the extended Lc is not `0000`). The code was already right; the test gap was closed.

### Re-read of 2026-12-15 against ISO/IEC 7816-4:2005 (through the `primarysource` ISO collection)

Every row of `ROADMAP.md` that names 7816-4 or ENVELOPE was read again at its anchor (§5.1, §5.1.1, §5.1.1.1,
§5.1.1.2, §5.1.2, §5.1.3, §7.6.1, §7.6.2, §8.1.1). Result:

- **No row of the earlier work disagreed with the standard.** The extended Lc and Le definitions, the `00` Le meaning
  256 and `0000` 65 536, the interindustry and proprietary status lists, Figure 1's grouping, `61XX` and `6CXX` and the
  GET RESPONSE layout of Table 81 all read as the code and the roadmap had them.
- **Two statements in this crate's own text were wrong and are corrected.** The doc comment on `StatusClass::Unclassified`
  still listed `66xx` among the unclassified values, although the code (and §5.1.3 Figure 1) make it an execution error;
  and the roadmap's ENVELOPE row said `C2`/`C3` were "not built". Documentation only; no behaviour changed.
- **One test gap** was found by mutation `M50`: nothing failed when `6CFF` stopped being a `WrongLength`. Added
  `iso7816_4::every_6c_answer_is_a_wrong_length_with_its_sw2`.
- **Upgraded** `[unread]` to `[ok]`: the chaining-bit range row (Tables 2 and 3). The limit is now enforced by
  `try_set_chaining` and `try_clear_chaining` and pinned by a test that failed under `M40`.
- **Built** from rows that were `[open]`: ENVELOPE (`C2`, `C3`, the 255-byte segmentation of ISO/IEC 7816-3:2006
  §12.2.7), class byte decoding (Tables 2 and 3: chaining, secure-messaging indication, channels 0 to 19), the
  re-issue after `6Cxx`, interindustry or proprietary or invalid status words, the named `67xx` to `6Fxx` values and
  `6883`/`6884`, and the structure of the historical bytes (§8.1.1).
- **Left `[unread]` because the extracted table is scrambled:** Table 4 (INS code to name; its two halves interleave) and
  Table 6 (the specific SW2 meanings; the `62` block's meanings are one place ahead of its codes). Table 88's
  logical-channel bits ran together and are not decoded. Tables 5, 81 and 82 have interleaved labels but values that can
  only belong to one field each; those rows say how each value was matched.

### Tables read from the PDF text runs (Table 4, Tables 5 and 6, Tables 85 to 88)

The rows the 2026-12-15 re-read left `[unread]` were read again from the PDF with `pdftotext -raw`, `-layout` and the text runs of
the page content stream (Python `pypdf`, output outside the repository). Result:

- **Table 4**: `-raw` prints each half one row per line. The two halves agree on all 51 INS codes and 39 command names, and
  disagree on two clause numbers (APPEND RECORD, WRITE BINARY); the clause headings settle both. The layout text is the
  scrambled one, `-raw` is not.
- **Table 6**: the `62` block is not scrambled in `-raw` (eight codes, eight meanings, in order). The layout text puts each
  meaning one line above its code; the content stream puts code and meaning in one run at one height, so the layout text was
  the wrong one.
- **Table 5**: the same check on the content stream pairs every code with its meaning; the earlier row's doubt about `6B00`,
  `6E00`, `6F00` is gone.
- **Table 88**: the two channel-assignment rows print one blank cell each. The content stream has the bit strings with the blank
  in the second place and the first place: by the card is bit 5, by the interface device is bit 4. The standard does not
  say what both set means.
- **Still open**: what both assignment bits set means; Table 87 inside file control parameters; the initial data string.

### Guard time, clock, `TA2`, `TC2`, SPU, file control parameters, initial access data, EF.ATR

Ids `M100` to `M123`. Applied once each, the changed line printed, `cargo test --no-fail-fast -p apdu-core` run, the file restored from a copy outside the
repository; every mutation compiled. One first attempt (`M117` as only a widened valid range) was dropped because the arm before it made it unreachable, so it
changed nothing; it was redone as a change of the invalid arm and the valid arm together.

| Id | Mutation | Caught by |
|---|---|---|
| M100 | `Atr::parse` refuses an equal type in consecutive `TD` bytes (`t <= prev`) | `atr::the_longest_atr_parses_with_all_thirty_one_groups` |
| M101 | `guard_time` uses 11 etu where the formula has 12 | `timing_clock::gt_without_t15_is_12_plus_n_etu`, `gt_with_t15_takes_r_from_ta1_not_from_the_etu_in_force`, `cgt_of_t1_is_gt_for_n_up_to_254_and_11_etu_for_255`, and two more |
| M102 | T=15 detected as T=14 when choosing `R` | `timing_clock::an_atr_applies_its_own_tc1_and_decides_r_by_the_presence_of_t15`, `a_reserved_ta1_matters_to_the_guard_time_only_when_t15_makes_r_come_from_it` |
| M103 | T=1 `CGT` for `N` = 255 is 12 etu | `timing_clock::cgt_of_t1_is_gt_for_n_up_to_254_and_11_etu_for_255`, `an_atr_applies_its_own_tc1_and_decides_r_by_the_presence_of_t15` |
| M104 | the `N` = 255 early return of `guard_time` removed | `timing_clock::gt_with_n_255_is_12_etu_for_pps_and_t0`, `an_atr_applies_its_own_tc1_and_decides_r_by_the_presence_of_t15` |
| M105 | `check_clock` in operation uses 5 MHz, not `f (max.)` | `timing_clock::in_operation_the_limit_is_the_f_max_of_the_fi_row` |
| M106 | the 1 MHz minimum becomes 1 Hz | `timing_clock::the_clock_limits_are_1_mhz_and_5_mhz_at_activation` |
| M107 | `starting_parameters` tests the implicit bit inverted | `timing_clock::ta2_decides_which_fi_and_di_are_in_force`, `a_reserved_ta1_is_an_error_unless_ta2_makes_it_irrelevant` |
| M108 | default `WI` is 1, not 10 | `timing_clock::wi_defaults_to_10_and_comes_from_tc2` |
| M109 | `t0_waiting_time` uses 96, not 960 | `timing_clock::the_t0_waiting_time_is_wi_times_960_times_fi` |
| M110 | life cycle `05`/`07` and `04`/`06` swapped | `fcp_initial::table_13_every_byte_value`, `a_select_response_gives_its_descriptor_and_life_cycle_whatever_precedes_them`, `ef_atr_carries_the_historical_data_elements_as_4x_0y_objects` |
| M111 | termination range starts at `08`, not `0C` | `fcp_initial::table_13_every_byte_value` |
| M112 | BER-TLV EF and SIMPLE-TLV EF codes swapped in the file descriptor | `fcp_initial::table_14_rows` |
| M113 | tag `82` of four bytes reads its record size from one byte | `fcp_initial::tag_82_has_the_five_shapes_of_table_12` |
| M114 | READ RECORD P2 low bits `101`, not `110` | `fcp_initial::length_two_with_bit_8_clear_is_read_record_by_short_ef` |
| M115 | reserved-bit mask of the initial access data first byte is bit 6 only | `fcp_initial::reserved_first_bytes_and_undefined_lengths_are_refused` |
| M116 | an initial access data of four bytes taken as a command APDU | `fcp_initial::reserved_first_bytes_and_undefined_lengths_are_refused` |
| M117 | `1E` accepted as the second byte of a tag field | `fcp_initial::invalid_tag_bytes_are_refused` |
| M118 | length field `84` refused | `fcp_initial::length_fields_follow_table_8` |
| M119 | the compact header of a `4X` object loses its shift (`X` in the low nibble) | `fcp_initial::a_4x_0y_object_is_the_compact_xy_object`, `ef_atr_carries_the_historical_data_elements_as_4x_0y_objects`, `ef_atr_without_an_element_has_none_and_a_bad_initial_access_says_so` |
| M120 | country code quartet `A` accepted | `fcp_initial::a_country_indicator_is_three_decimal_quartets_and_national_data` |
| M121 | EF.ATR path `3F002F00` | `fcp_initial::ef_dir_and_ef_atr_are_under_the_mf` |
| M122 | file descriptor bits 6 to 1 read through bit 7 | `fcp_initial::table_14_rows`, `table_14_every_other_value_is_reserved`, `a_select_response_gives_its_descriptor_and_life_cycle_whatever_precedes_them` |
| M123 | SPU proprietary test on bit 7, not bit 8 | `timing_clock::the_first_tb_for_t15_says_how_spu_is_used` |

### T=1 CRC

Ids `M130` to `M136`. Applied once each with `sed` to `src/t1.rs`, `cargo test -p apdu-core --test t1_blocks` run, the file restored from a copy outside the
repository and compared with `diff`; every mutation compiled.

| Id | Mutation | Caught by |
|---|---|---|
| M130 | generator polynomial term `x^5` moved to `x^4` | `t1_blocks::crc16_follows_the_division_of_13239_clause_4_2_5_2`, `a_message_followed_by_its_fcs_leaves_the_standards_remainder`, `crc16_of_known_inputs_is_the_value_computed_by_the_independent_script`, `a_crc_block_is_the_body_then_the_fcs_low_byte_first`, `a_wrong_crc_reports_both_values_and_swapped_bytes_are_wrong` |
| M131 | register preset to zeros, not all ones | the same five tests |
| M132 | the final ones complement removed | the same five tests |
| M133 | `encode_into` writes the CRC high byte first | `t1_blocks::a_crc_block_is_the_body_then_the_fcs_low_byte_first`, `the_largest_crc_block_is_259_bytes` |
| M134 | `parse` reads the CRC high byte first | `t1_blocks::a_wrong_crc_reports_both_values_and_swapped_bytes_are_wrong`, `a_crc_block_is_the_body_then_the_fcs_low_byte_first`, `the_largest_crc_block_is_259_bytes` |
| M135 | `parse` leaves NAD out of the CRC | `t1_blocks::a_crc_block_is_the_body_then_the_fcs_low_byte_first`, `a_wrong_crc_reports_both_values_and_swapped_bytes_are_wrong`, `the_largest_crc_block_is_259_bytes` |
| M136 | the table is built with the unreflected polynomial | the same five tests as `M130` |

### EF.DIR

Ids `M137` to `M147`. Each applied once to `src/dir.rs` by a script, `cargo test -p apdu-core --test ef_dir` run, the file restored from a copy and compared; every mutation compiled.

| Id | Mutation | Caught by |
|---|---|---|
| M137 | `ApplicationTemplate::from_value` accepts a second AID | `ef_dir::a_template_has_one_and_only_one_application_identifier` |
| M138 | a file reference of two bytes no longer selects by path (`>= 3`) | `ef_dir::selection_follows_the_three_cases_of_8_2_2_3` |
| M139 | a one-byte file reference taken as DF name selection | `ef_dir::selection_follows_the_three_cases_of_8_2_2_3` |
| M140 | path and commands together no longer an error | `ef_dir::selection_follows_the_three_cases_of_8_2_2_3` |
| M141 | first and next SELECT by AID swap P2 (`02` first) | `ef_dir::select_by_aid_is_00a4_0400_first_and_0402_after` |
| M142 | every pair of an EF path selected with P1 `02` | `ef_dir::a_path_is_selected_pair_by_pair_and_an_ef_ends_with_p1_02` |
| M143 | READ RECORD(S) for EF.DIR P2 `04`, not `05` | `ef_dir::the_access_method_of_the_card_service_data_byte_picks_the_read_command` |
| M144 | GET DATA INS `CB` | the same test as `M143` |
| M145 | a reserved access value reads as READ BINARY | the same test as `M143` |
| M146 | a path of two bytes accepted (retired: two bytes are now accepted, see `M157`) | `ef_dir::a_path_is_selected_pair_by_pair_and_an_ef_ends_with_p1_02` |
| M147 | a bare `4F` object in EF.DIR returned as `Other` | `ef_dir::ef_dir_is_templates_and_bare_aids_in_any_order` |

### Table 5

Ids `M148` to `M151`. Applied once each to `src/status.rs` or `src/specific.rs` by a script, `cargo test -p apdu-core --test iso7816_4_tables table_5` run, the file restored; every mutation compiled.

| Id | Mutation | Caught by |
|---|---|---|
| M148 | `StatusWord::class` ends the execution errors at `65`, not `66` | `iso7816_4_tables::table_5_rows_group_as_figure_1_and_the_raw_text` |
| M149 | `6B00` no longer interindustry in `validity` | the same test |
| M150 | `response_data_allowed` forbids data from SW1 `65`, not `64` | the same test |
| M151 | `68XX` no longer interindustry in `validity` | the same test |

### `FF` padding

Ids `M152` and `M153`, applied once each to `src/tlv.rs`, `cargo test -p apdu-core --test ef_dir` run, the file restored from a copy. The defect: `FF` was read as the start of a tag, though §5.2.2.1 makes it padding by default, so `FF 4F 01 A0` in EF.DIR gave an object with tag `FF4F` instead of the AID.

| Id | Mutation | Caught by |
|---|---|---|
| M152 | `FF` is never skipped | `ef_dir::ff_padding_between_entries_is_skipped_by_default`, `ff_starts_a_tag_only_when_the_data_coding_byte_declares_it` |
| M153 | `FF` is skipped even with `with_ff_tags` | `ef_dir::ff_starts_a_tag_only_when_the_data_coding_byte_declares_it` |

### Application identifier length

Ids `M154` to `M156`, applied once each to `src/dir.rs`, `cargo test -p apdu-core --test ef_dir` run, the file restored from a copy. The defect: a 17-byte or empty `4F` was accepted as an application identifier; §8.2.1.2 says "up to sixteen bytes", and an empty one would give a SELECT with no data field.

| Id | Mutation | Caught by |
|---|---|---|
| M154 | an empty identifier is accepted | `ef_dir::an_application_identifier_has_one_to_sixteen_bytes` |
| M155 | a 17-byte identifier is accepted | the same test |
| M156 | a bare `4F` object in EF.DIR is not checked | the same test |

`M157`, applied once to `src/dir.rs`, `cargo test -p apdu-core --test ef_dir` run, the file restored from a copy.

| Id | Mutation | Caught by |
|---|---|---|
| M157 | `select_path` refuses a path of two bytes (`path.len() < 4`) | `ef_dir::a_two_byte_file_reference_classed_as_a_path_can_be_selected` |

`M158` and `M159`, applied once each, `cargo test -p apdu-core --test timing_clock` run, the file restored from a copy.

| Id | Mutation | Caught by |
|---|---|---|
| M158 | `FiDi::etus` multiplies without saturating | `timing_clock::an_etu_count_or_a_cwi_too_large_for_the_result_saturates` |
| M159 | `Params::cwt_etu` shifts without the check (`11 + (1u32 << cwi)`) | the same test |

### Card capabilities from two places, logical channels and ENVELOPE `C3`

`M360` to `M368`, applied once each to `src/channel.rs` by a script, `cargo test -p apdu-core -p apdu-exchange --test channels` run, the original bytes written back; every mutation compiled.

| Id | Mutation | Caught by (`tests/channels.rs`) |
|---|---|---|
| M360 | the card-assigned open carries no Le | `the_five_forms_of_table_41` |
| M361 | channel numbers are not bounded below, and 20 is taken | `channel_numbers_outside_1_to_19_are_refused` |
| M362 | close by CLA is built on the basic channel | `closing_the_channel_of_cla_needs_a_non_basic_one` |
| M363 | a class without a channel builds a command | `only_interindustry_classes_have_channels` |
| M364 | `80nn` is read as an open | `every_p1_p2_is_one_form_or_reserved_and_the_builder_round_trips` |
| M365 | assigned channel 0 is accepted | `the_assigned_channel_is_one_byte_from_01_to_13` |
| M366 | the status of the open is not looked at | the same test |
| M367 | a warning is not a completion | `completed_is_normal_or_warning_processing` |
| M368 | the first of several bytes is taken | `the_assigned_channel_is_one_byte_from_01_to_13` |

`M160` to `M170`, applied once each to `src/envelope.rs` (`M160` to `M163`), `src/historical.rs` (`M164` to `M166`, `M168` to `M170`) or `src/ef_atr.rs` (`M167`) by a script, `cargo test` run for the file's test (`iso7816_4` or `fcp_initial` here, `card` of `apdu-exchange` for `M168` to `M170`), the original bytes written back; every mutation compiled.

| Id | Mutation | Caught by |
|---|---|---|
| M160 | the chaining bit is not set on a split `C3` string | `iso7816_4::a_long_data_object_is_split_under_command_chaining` |
| M161 | a split `C3` string is accepted under any class byte | `iso7816_4::a_long_data_object_is_refused_where_there_is_no_chaining_bit` |
| M162 | a `C2` string is chained too | `iso7816_4::the_splitter_cuts_at_255_bytes` and others |
| M163 | the last `C3` command has the chaining bit as well | `iso7816_4::a_long_data_object_is_split_under_command_chaining` |
| M164 | "no logical channel" is ignored | `iso7816_4::the_channel_bits_say_which_class_bytes_may_be_used` |
| M165 | five channels take Table 2 only | the same test |
| M166 | Table 2 only lets channel 4 through | the same test |
| M167 | no third table is read from EF.ATR | `fcp_initial::ef_atr_states_the_software_function_tables` |
| M168 | chaining needs both places | `card::a_capability_stated_in_either_place_is_stated` |
| M169 | extended fields are read from the first place only | the same test |
| M170 | the first place wins where the channel bits differ | `card::places_that_disagree_on_channels_do_not_narrow_them` |

### Re-reading of 2026-12-25

Ids `M800` to `M803`. Applied once each with a scripted replacement, the changed line printed, `cargo clean -p apdu-core` and `cargo test -p apdu-core --test <file>` run, the file restored from a copy outside the repository and compared with `diff`; every mutation compiled.
The tables of ISO/IEC 7816-3 (Tables 7 and 8) and ISO/IEC 7816-4 (Tables 4, 6, 85 to 88) were read from positioned text runs of the PDF, because the extracted text of Tables 7 and 8 lists the cells out of order.

| Id | Mutation | Caught by |
|---|---|---|
| M800 | a header-only command parsed as `Form::Extended` | `command_forms::parse_every_short_case`, `encode_then_parse_agrees_on_every_form_and_case` |
| M801 | `MAX_ATR_LEN` 32 | `atr::the_longest_atr_parses_with_all_thirty_one_groups` |
| M802 | `Block::parse` checks NAD and PCB before the LRC | `t1_blocks::a_corrupted_pcb_reads_as_an_lrc_error_not_an_unknown_encoding` |
| M803 | `Pps::parse` does not refuse bit 8 of `PPS0` | `fidi_pps::parse_refuses_each_broken_frame_with_its_own_error` |
