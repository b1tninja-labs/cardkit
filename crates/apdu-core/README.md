# apdu-core

Short and extended APDU framing, status-word classification, command chaining and GET RESPONSE for smart-card
work. No I/O, no dependencies, no allocation, `unsafe` forbidden by the workspace lint table. Specified by the
`apdu-core` row of `docs/design/layers.md`; the status of every obligation is in `ROADMAP.md`.

- `#![no_std]`. Parsing borrows from the input slice. Encoding writes into a caller-supplied `&mut [u8]` and
  returns the number of bytes written, or an `Error`; nothing is written unless the whole APDU fits.
- It does not transmit, does not follow `61xx` or `6Cxx`, and has no PIV names. Those belong to `apdu-exchange`
  and `piv-model`.
- Sources: SP 800-73-5 Part 2 and CCID 1.1 were read, and ISO/IEC 7816-4:2005 and ISO/IEC 7816-3:2006 through the
  primarysource `iso` collection (7816-4 has later editions; which is current is not recorded). Anchors name the
  edition, `ISO/IEC 7816-4:2005 §x`.

## Public API (names)

- Command: `Command`, `Form`, `HEADER_LEN`, `SHORT_MAX_LC`, `SHORT_MAX_LE`, `EXTENDED_MAX_LC`, `EXTENDED_MAX_LE`;
  methods `Command::{new, with_data, with_le, natural_form, encoded_len, encode_into, parse}`.
- Response: `Response` with `Response::parse`.
- Status: `StatusWord` (`new`, `sw1`, `sw2`, `to_bytes`, `is_success`, `class`, `SUCCESS`) and `StatusClass`
  (`Success`, `MoreData`, `Warning`, `Counter`, `ExecutionError`, `WrongLength`, `CheckingError`, `Unclassified`).
- Chaining: `CHAINING_BIT`, `set_chaining`, `clear_chaining`, `is_chaining`, `Fragmenter` (`new`,
  `with_chunk_len`), `DEFAULT_CHUNK_LEN`, `MAX_CHUNK_LEN`.
- GET RESPONSE: `GET_RESPONSE_INS`, `get_response`, `get_response_for`.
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
6. **The chaining helpers are plain bit operations on CLA.** They do not check the class range. In ISO/IEC
   7816-4:2005 §5.1.1 bit 5 is the chaining flag in `00` to `1F` and `40` to `7F`; it is reserved in `20` to `3F`
   and application-defined in the proprietary `80` to `FE`.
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

## Corrections from ISO/IEC 7816

Read against ISO/IEC 7816-4:2005 (the primarysource `iso` collection; later editions exist and the current one is
not recorded):

- **`66xx` is an execution error.** Figure 1 of §5.1.3 groups `64XX` to `66XX` as execution errors and `67XX`
  to `6FXX` as checking errors; the status word class had `66xx` as unclassified. Fixed, with
  `response_status::sw1_66_is_an_execution_error_with_the_rest_of_64_to_66` and the `0x6600` row of
  `classification_table`, which both failed on the old code. Found by a settle agent that wrote the failing test
  first; the clause was read again before the code was changed.
- **The class-byte limit of the chaining helpers was misdescribed.** The doc comment on `CHAINING_BIT`, this README
  and the roadmap said bit 5 is chaining only in `0x` to `3x` and belongs to the channel and secure-messaging
  field in `4x` to `7x`. §5.1.1 Table 3 says bit 5 is the chaining flag in `40` to `7F` too (bit 6 is secure
  messaging, bits 4 to 1 the channel). Documentation only; behaviour unchanged. No test can fail on a comment.
- **A test gap in the zero extended Lc.** With the check removed (mutation `M17`) every existing test still passed,
  because none had `00 00 00` and two more bytes. Added
  `command_forms::parse_rejects_extended_lc_zero_even_when_the_rest_looks_like_a_case_4e` (ISO/IEC 7816-3:2006
  §12.1.3: the extended Lc is not `0000`). The code was already right; the test gap was closed.
