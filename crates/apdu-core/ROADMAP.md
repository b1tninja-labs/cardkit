# apdu-core roadmap fragment

Sources: NIST SP 800-73-5 Part 2 (July 2024), cited `SP 800-73-5 Part 2 §x`; USB *Smart Card CCID Specification* Rev 1.1,
cited `CCID 1.1 §x`; ISO/IEC 7816-4, which is NOT in the corpus and is cited `ISO/IEC 7816-4 <clause> (not in corpus)`.
Design: `docs/design/layers.md` (the `apdu-core` row of the crate map and §3, the list of statements that cannot be verified).

Status: `[ok]` the named test exists, passes, and failed when the code it covers was deliberately broken (the mutation id
is in the Test cell; the mutations are listed in `README.md`). `[unread]` the test passes but the only anchor is
ISO/IEC 7816-4, which nobody read for this crate; the Obligation cell ends with `Settled by:` naming the clause that
would promote the row. `[open]` not done, or nothing to test.

Test = `file::function` under `tests/`, or `src/<module>::tests::function` for unit tests. Vectors taken from the
standard are labelled `from SP 800-73-5 Part 2 <section>` in the test's comment, every other one `constructed`.

## Command APDU, short form

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | Case 1: header only, 4 bytes; case 2: header + Le; case 3: header + Lc + data; case 4: header + Lc + data + Le, in that order | CCID 1.1 §7.3 (`dwLength` 4, 5, Lc+5, Lc+6; `abData = CLA,INS,P1,P2,Lc,Data(Lc),00h`); SP 800-73-5 Part 2 §3.1.1, §3.1.2, §3.2.1, §3.2.2 command syntaxes | command_forms::short_case_1_is_the_header; command_forms::short_case_2_le_only; command_forms::short_case_3_data_only [M1]; command_forms::short_case_4_lc_then_data_then_le [M1]; command_forms::short_lengths_match_ccid_dw_length |
| [ok] | Short Le `00` on the wire means 256, both ways; 255 is `FF` | SP 800-73-5 Part 2 Appendix A.3 Table 24 (Le `'00'`: "expected length of the response data field is 256 bytes") | command_forms::le_256_is_wire_00_in_short_form [M2]; sp800_73_vectors::table_22_request_challenge_is_case_4_with_le_256 |
| [ok] | Short Lc is one byte, up to `FF` (255) | SP 800-73-5 Part 2 Appendix A.3 Table 24 (`Lc = FF`), §4.2.4 ("first 255 bytes") | command_forms::lc_255_fits_short_and_256_does_not [M5]; sp800_73_vectors::table_24_chain_splits_into_ff_and_0b |
| [ok] | Data of 256 bytes is `DataTooLong` in the short form, and `natural_form` moves it to the extended form | SP 800-73-5 Part 2 §4.2.4 (256 to 510 bytes need two APDUs, so one short APDU cannot carry 256); a one-byte Lc cannot hold 256 | command_forms::lc_255_fits_short_and_256_does_not [M5]; command_forms::a_256_byte_payload_goes_extended_with_lc_0100 |
| [ok] | Le of 0 or above the form's maximum is `LeOutOfRange`, distinct from `DataTooLong` and `BufferTooSmall` | design: layers.md §2 (`apdu-core` row) | command_forms::le_out_of_range_is_its_own_error |
| [ok] | A buffer that is too small is `BufferTooSmall { needed, available }` and nothing is written; bytes past the returned length are untouched | design: layers.md §2 | command_forms::buffer_too_small_reports_the_need_and_writes_nothing; command_forms::a_longer_buffer_is_left_untouched_past_the_length_returned |
| [ok] | The largest short APDU is 261 bytes | CCID 1.1 §5.1 (`dwMaxCCIDMessageLength`: "between 261 + 10 (header) and 65544 + 10") | command_forms::largest_apdus_match_ccid_message_length_bounds [M5] |
| [ok] | Worked commands of SP 800-73-5 Part 2 encode and parse byte for byte: Table 22 command 1, Table 23 command 1, Table 24 last command, SM `0C CB 3F FF 20 ...`, `0C 20 00 80 0A ...`, Table 26 | SP 800-73-5 Part 2 Appendix A.1, A.2, A.3, A.6, A.6.1 | sp800_73_vectors::table_22_request_challenge_is_case_4_with_le_256; sp800_73_vectors::table_24_last_command_parses; sp800_73_vectors::secure_messaging_get_data_lc_is_32; sp800_73_vectors::secure_messaging_verify_without_data_lc_is_10; sp800_73_vectors::table_26_lc_is_80 |
| [ok] | The command syntaxes (SELECT case 4, GET DATA Lc `05` + Le `00`, VERIFY without data case 1, CHANGE REFERENCE DATA case 3) encode to the case the standard names | SP 800-73-5 Part 2 §3.1.1, §3.1.2, §3.2.1, §3.2.2 (vectors constructed from the syntax tables; AID from SP 800-73-5 Part 1 §2.2) | sp800_73_vectors::select_piv_aid_is_case_4; sp800_73_vectors::get_data_is_case_4_with_lc_05; sp800_73_vectors::verify_status_check_is_case_1; sp800_73_vectors::change_reference_data_is_case_3 |
| [ok] | Two printed Lc values of the standard are wrong and are not accepted as printed: Table 22 command 2 (Lc `0C`, data is 20 bytes) and Table 23 command 2 (Lc `18`, data is 40 bytes); the corrected values parse | SP 800-73-5 Part 2 Appendix A.1 Table 22, A.2 Table 23, recounted | sp800_73_vectors::table_22_second_command_printed_lc_does_not_match_its_data; sp800_73_vectors::table_23_second_command_printed_lc_does_not_match_its_data |

## Command APDU, extended form and parsing

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [unread] | Extended Lc is `00` + two bytes, big endian, 1..=65535, before the data. Settled by: ISO/IEC 7816-4:2020 clause 5 | ISO/IEC 7816-4 clause 5 (not in corpus); cross-check CCID 1.1 §5.1 (largest extended message 65544 = 4+3+65535+2) | command_forms::extended_case_3_data_only; command_forms::extended_lc_is_big_endian [M11]; command_forms::extended_data_limit; command_forms::largest_apdus_match_ccid_message_length_bounds |
| [unread] | Extended Le is two bytes after data (case 4) or `00` + two bytes without data (case 2); `0000` means 65536. Settled by: ISO/IEC 7816-4:2020 clause 5 | ISO/IEC 7816-4 clause 5 (not in corpus) | command_forms::extended_case_2_le_only; command_forms::extended_case_4_lc_then_data_then_le; command_forms::le_65536_is_wire_0000_in_extended_form [M9] |
| [unread] | `Command::parse` applies the ISO length-decoding rule on the first byte after the header (0 bytes case 1; 1 byte Le; non-zero first byte short Lc; zero first byte with 3 or more bytes extended), and rejects a length that fits no case. Settled by: ISO/IEC 7816-4:2020 clause 5 | ISO/IEC 7816-4 clause 5 (not in corpus); checked on the short worked commands of SP 800-73-5 Part 2 Appendix A (see the `[ok]` row above) | command_forms::parse_every_short_case; command_forms::parse_every_extended_case; command_forms::parse_ambiguity_resolved_by_first_body_byte; command_forms::parse_rejects_malformed_input; command_forms::encode_then_parse_agrees_on_every_form_and_case; command::tests::short_le_and_extended_le_decode_zero_as_the_maximum [M2, M9] |
| [unread] | A header-only command parses as short, since the two forms are the same four bytes; an extended command that would fit the short form parses as extended. Settled by: ISO/IEC 7816-4:2020 clause 5 | ISO/IEC 7816-4 clause 5 (not in corpus) | command_forms::encode_then_parse_agrees_on_every_form_and_case |
| [unread] | A command shorter than 4 bytes is `CommandTooShort`; short Lc 0 and extended Lc 0 are `BadCommandLength`. Settled by: ISO/IEC 7816-4:2020 clause 5 | ISO/IEC 7816-4 clause 5 (not in corpus) | command_forms::parse_rejects_malformed_input |

## Response APDU and status words

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | A response is data followed by the last two bytes as `SW1 SW2`; the data may be empty | SP 800-73-5 Part 2 §3.1.1, §3.1.2 (response syntax); CCID 1.1 §7.3 (`abData = Data, SW1, SW2`) | response_status::response_of_exactly_two_bytes_has_no_data [M6]; response_status::response_with_data [M6]; response_status::status_is_the_trailing_two_bytes [M6] |
| [ok] | Fewer than two bytes is the distinct `ResponseTooShort` | the same syntaxes: `SW1-SW2` is always present | response_status::response_of_one_byte_or_none_is_too_short |
| [ok] | `StatusWord(u16)` with `sw1()`, `sw2()`, `to_bytes()`; `9000` is the only success | SP 800-73-5 Part 2 §3.1.1 (`'90' '00'` Successful execution) | response_status::status_word_bytes; response_status::only_9000_is_success; status::tests::sw1_and_sw2_split_big_endian |
| [ok] | `61xx` is `MoreData` with the raw SW2 (`00` kept as 0, meaning 256 or more) | SP 800-73-5 Part 2 §3.1.2 (`61 xx`: SW2 encodes the number of response bytes still available), Appendix A.4.1, A.6 Table 25 (`61 00`) | response_status::classification_table |
| [ok] | `63Cx` is `Counter` with the low nibble, checked before the generic `63xx` warning | SP 800-73-5 Part 2 §3.2.1 (`63 CX`, X is the number of further retries), Appendix A.6 Table 25 (`63 C3`) | response_status::classification_table [M7]; status::tests::counter_is_checked_before_the_generic_63_warning [M7] |
| [unread] | `62xx` and other `63xx` are warnings; `64xx` and `65xx` execution errors; `67xx` to `6Fxx` checking errors grouped; anything else (`66xx`, `90xx` other than `9000`, `6000`, `7xxx`) unclassified. Settled by: ISO/IEC 7816-4:2020 clause 5 (status bytes) | ISO/IEC 7816-4 clause 5 (not in corpus); SP 800-73-5 Part 2 only lists `6300`, `6982`, `6983`, `6A80`, `6A81`, `6A82`, `6A86` as command results | response_status::classification_table |
| [unread] | `6Cxx` is `WrongLength` with the raw SW2 as the exact Le. Settled by: ISO/IEC 7816-4:2020 clause 5 (status bytes) and ISO/IEC 7816-3 for the T=0 procedure | ISO/IEC 7816-4 clause 5 (not in corpus); SP 800-73-5 Part 2 never uses `6Cxx`; CCID 1.1 §7.3 shows `6C XX` in T=0 sequences only | response_status::classification_table |
| [ok] | No PIV-specific name or meaning in this crate | design: layers.md §2 (`apdu-core` must not depend on PIV) | none: review of `src/status.rs`; `StatusClass` names only ISO families |

## Command chaining and GET RESPONSE

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | The chaining bit is CLA bit 5 (`0x10`): `set_chaining`, `clear_chaining`, `is_chaining`; `00`/`10` and `0C`/`1C` pair up | SP 800-73-5 Part 2 Appendix A.3 Table 24 ("Bit 5 of the CLA byte is set to one"), A.4.1 (`'10'`, `'00'`), §3.2.1 (CLA `00` or `10`, `0C` or `1C`), §4.2.4 | chaining::chaining_bit_is_0x10_and_the_helpers_use_it [M3]; chain::tests::set_and_clear_are_inverse_on_a_cla_without_the_bit |
| [unread] | Bit 5 is a chaining flag only in the first interindustry class bytes; the helpers are plain bit operations and do not check the class range. Settled by: ISO/IEC 7816-4:2020 clause 5 (class byte) | ISO/IEC 7816-4 clause 5 (not in corpus) | none: the limit is documented, not enforced |
| [ok] | The fragmenter yields chunks of at most 255 bytes; every command but the last has the chaining bit set, exactly `chunk_len` data bytes and no Le; the last has the bit cleared, the rest of the data and the original Le | SP 800-73-5 Part 2 Appendix A.4.1 (first command: CLA `10`, "Le Absent"; last: CLA `00`, Le `00`), Table 24, §4.2.4 | chaining::payload_256_is_255_then_1 [M8]; chaining::payload_700_is_255_255_190 [M4, M8]; chaining::exactly_510_bytes_has_no_empty_trailing_chunk [M12]; sp800_73_vectors::table_24_chain_splits_into_ff_and_0b |
| [ok] | 0, 1 and 255 bytes are one unchained command; 256 bytes is 255 + 1; 700 is 255 + 255 + 190 | SP 800-73-5 Part 2 §4.2.4 (256 to 510 bytes across two APDUs) | chaining::zero_bytes_is_one_unchained_command; chaining::one_byte_is_one_unchained_command; chaining::exactly_255_bytes_is_one_unchained_command [M4, M12]; chaining::payload_256_is_255_then_1; chaining::payload_700_is_255_255_190 |
| [ok] | The chunk length is configurable, default 255, valid 1..=255, else `InvalidChunkLen` | design: layers.md (chunk length configurable) | chaining::chunk_length_is_configurable; chaining::chunk_length_must_be_1_to_255 |
| [ok] | Secure-messaging chains: first command CLA `1C`, last `0C`, 255 then 35 bytes, Le `00` on the last | SP 800-73-5 Part 2 §4.2.4, Appendix A.6 Table 25 | sp800_73_vectors::secure_messaging_chain_1c_then_0c; chaining::secure_messaging_class_keeps_its_other_bits |
| [ok] | GET RESPONSE is `CLA C0 00 00 Le`, CLA configurable; `get_response_for` takes Le from SW2 of a `61xx` (`61 00` gives 256) and returns `None` for any other status word | SP 800-73-5 Part 2 Appendix A.4.1 Command 3, A.3 (`00 C0 00 00 08`), §4.2.6 (`00 C0 00 00 00`), A.6 Table 25 (`00 C0 00 00 1B`, `00 C0 00 00 A3`); CCID 1.1 §7.3 (CLA of GET RESPONSE varies) | response_status::get_response_builds_00_c0_00_00_le [M10]; response_status::get_response_class_is_configurable; response_status::get_response_for_takes_le_from_sw2_and_only_for_61xx; sp800_73_vectors::get_response_commands_of_the_standard; sp800_73_vectors::table_24_response_61_08_leads_to_get_response_08; sp800_73_vectors::table_25_61_00_requests_256 |
| [unread] | INS `C0` is GET RESPONSE. Part 2 uses it without defining it. Settled by: ISO/IEC 7816-4:2020 clause 7 (GET RESPONSE) | ISO/IEC 7816-4 clause 7 (not in corpus); used at SP 800-73-5 Part 2 §3.1.2 footnote 5, §3.2.4, §4.2.6, Appendix A.3, A.4.1 Command 3, A.5.1.1.1 Command 3 | response_status::get_response_builds_00_c0_00_00_le [M10] |

## Not done

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | Acting on `61xx` (GET RESPONSE loop) and `6Cxx` (resend with the exact Le) | SP 800-73-5 Part 2 §3.1.2 footnote 5, Appendix A.4.1 | none: the job of `apdu-exchange`; this crate only classifies and builds the command |
| [open] | Secure messaging: building and checking `0C`/`1C` commands, C-MAC, R-MAC | SP 800-73-5 Part 2 §4.2 | none: needs a cipher and the key schedule of §4.1; out of scope for a framing crate (the `0C`/`1C` class bytes are only carried) |
| [open] | T=0 and T=1 block framing, procedure bytes, WTX, I-block chaining | ISO/IEC 7816-3 (not in corpus); CCID 1.1 §7.2, §7.4 | none: out of scope, and needs ISO/IEC 7816-3 |
| [open] | ENVELOPE (INS `C2`) | ISO/IEC 7816-4 (not in corpus); CCID 1.1 §7.3 example only | none: not built |
| [open] | Class bytes beyond the first interindustry range (logical channels, further interindustry chaining semantics) | ISO/IEC 7816-4 clause 5 (not in corpus) | none: the helpers ignore the class range |
| [open] | The APDUs are checked against bytes captured from a real card or reader | none | none: every vector is from the standard's tables or constructed |
| [open] | The source tables were read from a rendered page | none | none: the worked APDUs were read from the layout text and `pdftotext -raw`, which share one text layer; no page image was viewed |
| [ok] | Status words `64xx` to `66xx` are execution errors and `67xx` to `6Fxx` checking errors | ISO/IEC 7816-4:2005 §5.1.3, Figure 1 (read through the primarysource `iso` collection; later editions not checked) | `tests/response_status.rs::sw1_66_is_an_execution_error_with_the_rest_of_64_to_66`, `classification_table` (failed on the old `66xx` classification) |
