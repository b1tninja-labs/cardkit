# apdu-exchange roadmap fragment

Sources: NIST SP 800-73-5 Part 2 (July 2024), cited `SP 800-73-5 Part 2 §x`; USB *Smart Card CCID Specification* Rev 1.1,
cited `CCID 1.1 §x`; ISO/IEC 7816-3 and -4 and the PC/SC specification, which are NOT in the corpus and are cited
`ISO/IEC 7816-4 <clause> (not in corpus)` and `PC/SC (not in corpus)`.
Design: `docs/design/layers.md` (the `apdu-exchange` row of the crate map, and §3, the list of statements that cannot be
verified).

Status: `[ok]` the named test exists, passes, and failed when the code it covers was deliberately broken (the mutation id
`Mn` is in the Test cell; the mutations are listed in `README.md`). `[unread]` the test passes but the only anchor is a
standard nobody read for this crate; the Obligation cell ends with `Settled by:` naming the clause that would promote
the row. `[open]` not done, or nothing to test.

Test = `file::function` under `tests/`, or `src/<module>::tests::function` for unit tests. Vectors taken from the
standard are labelled `from SP 800-73-5 Part 2 <section>` in the test's comment, every other one `constructed`. Every
test replays a scripted transport that fails if the bytes sent differ from the expected ones, so each row asserts the
wire traffic, not only the result.

## Transport and capabilities

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | One encoded command goes in, one response APDU comes out; the transport's own error is carried through unchanged, from the first command, from a chain member and from the second GET RESPONSE | CCID 1.1 §6.1.4 and §7.3 (one `PC_to_RDR_XfrBlock` and one `RDR_to_PC_DataBlock` per APDU) | traffic::a_transport_error_on_the_second_get_response_is_carried_through_unchanged [M17]; traffic::a_transport_error_on_the_first_command_and_on_a_chain_member_are_carried_through [M17] |
| [ok] | A response shorter than two bytes is `Apdu(ResponseTooShort)`; a transport reporting more bytes than its buffer is `TransportLength` | SP 800-73-5 Part 2 §3.1.2 (a response ends in `SW1-SW2`); CCID 1.1 §7.3 (`abData = Data, SW1, SW2`) | traffic::a_response_of_one_byte_is_a_parse_error_and_an_overlong_claim_is_a_length_error [M18, M24] |
| [ok] | `Capabilities::default()` is a short-APDU transport (261 and 258 bytes) that leaves `61xx` and `6Cxx` to the host; `Policy::default()` chains when needed, resends once, 256 GET RESPONSE | CCID 1.1 §5.1 (`dwMaxCCIDMessageLength`, 261 = 4+1+255+1); design: layers.md §2 | traffic::the_default_capabilities_leave_resolution_to_the_host [M25, M26] |
| [ok] | At the CCID APDU level the reader performs GET RESPONSE itself and the host sees data and `9000`, so the host must NOT send it: a `61xx` that still reaches the host is returned, not followed | CCID 1.1 §7.3 (T=0 case 4 sequence: the reader sends `CLA*, C0, 00, 00, Licc`, `abData = Data(Licc), 90h, 00h`; `bClassGetResponse` §5.1) | traffic::when_the_reader_resolves_a_61xx_that_reaches_the_host_is_not_followed [M7]; traffic::when_the_reader_resolves_the_full_reply_arrives_with_9000_and_one_command_is_sent |
| [ok] | At the TPDU level (and so on a transport that does not resolve) the host sends `CLA C0 00 00 Le` itself | CCID 1.1 §7.4 (T=0 case 4, short APDU transportation: `abData = (CLA,C0,00,00,Le)` sent by the host) | traffic::sw2_zero_in_61_00_asks_for_256_and_61_01_asks_for_one [M2, M7]; traffic::a_1856_byte_object_is_reassembled_from_256_byte_pieces [M2] |
| [unread] | At the APDU level the reader also resolves `6Cxx`, so the host must not resend. CCID shows the reader resending a T=0 case 2 header with P3 = `XX` after `6C XX`; the rule that the host then does nothing is the same. Settled by: ISO/IEC 7816-3 T=0 procedure bytes and ISO/IEC 7816-4 clause 5 | CCID 1.1 §7.3 (T=0 case 2 sequences, "length not accepted by the ICC": `6C,XX` then `CLA,INS,P1,P2,XX`); ISO/IEC 7816-4 clause 5 (not in corpus) | traffic::when_the_reader_resolves_a_6cxx_is_not_resent_either [M14] |
| [unread] | A PC/SC transport cannot learn the exchange level (invisible via PC/SC), so it leaves `reader_resolves` false; the host loop is then a no-op when the reader already resolved the status (it sees `9000`). Settled by: PC/SC Part 3 (`SCardTransmit`, `SCardGetAttrib`) and a trace from a real reader | PC/SC (not in corpus); design: layers.md §2 and §3 | traffic::a_host_resolving_transport_that_already_got_9000_sends_no_get_response; traffic::the_default_capabilities_leave_resolution_to_the_host [M26] |

## Form selection and chaining

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | A command that fits one short APDU is sent short, even on an extended-capable transport | CCID 1.1 §3.2.2 (an extended-level CCID accepts both); SP 800-73-5 Part 2 Table 24 (`Lc = FF` short) | exchange::tests::short_form_wins_when_it_fits_even_on_an_extended_transport [M22] |
| [ok] | The transport's capability changes the form: 300 data bytes go as one command when the transport takes extended, as a 255 + 45 chain when it is short-only | CCID 1.1 §3.2.2 ("a CCID that indicates a short APDU exchange only accepts short APDU"); SP 800-73-5 Part 2 §4.2.4 (255 bytes first) | traffic::a_300_byte_command_goes_extended_when_the_transport_takes_extended [M12]; traffic::the_same_300_byte_command_is_chained_when_the_transport_is_short_only [M12]; exchange::tests::a_256_byte_command_is_extended_only_where_the_transport_allows [M12] |
| [unread] | The extended form is `00` + two-byte Lc, data, two-byte Le (`0100` for 256); Le above 256 needs it. Settled by: ISO/IEC 7816-4 clause 5, extended length fields | ISO/IEC 7816-4 clause 5 (not in corpus), encoded by `apdu-core` | traffic::a_300_byte_command_goes_extended_when_the_transport_takes_extended; traffic::le_above_256_needs_extended_and_is_an_error_on_a_short_transport [M12] |
| [ok] | An Le no form can carry is `Apdu(LeOutOfRange)` with nothing sent, not clamped and not chained; a command whose data does not fit but whose Le is fine is chained | design: layers.md §2 | traffic::le_above_256_needs_extended_and_is_an_error_on_a_short_transport [M12] |
| [ok] | Data of 0, 1 and 255 bytes is one command, never a chain; a command of exactly `max_command` bytes fits | SP 800-73-5 Part 2 §4.2.4 ("the first 255 bytes"), Table 24 (`Lc = FF`); CCID 1.1 §5.1 (261) | traffic::data_of_0_1_and_255_bytes_is_one_command_never_a_chain [M27]; traffic::chaining_never_still_sends_a_command_that_fits [M27] |
| [ok] | Data of 256 bytes is chained 255 + 1 and 700 bytes 255 + 255 + 190: CLA chaining bit (`10`) on every command but the last (`00`), Lc `FF` on a full chunk, Le only on the last, a chain with no Le has none | SP 800-73-5 Part 2 Table 24 and Appendix A.4.1 (CLA `10` with Lc `FF` and "Le: Absent", last CLA `00` with Le `00`) | traffic::data_of_256_bytes_is_chained_255_then_1 [M1, M28]; traffic::data_of_700_bytes_is_chained_255_255_190_with_le_only_on_the_last [M1, M28]; traffic::a_chain_without_le_has_no_le_on_any_command [M28] |
| [ok] | The worked chain of Table 24 is reproduced byte for byte: `10 87 07 9A FF ...` then `00 87 07 9A 0B ... 00` then `00 C0 00 00 08` | SP 800-73-5 Part 2 Appendix A.3 Table 24 | sp800_73_vectors::table_24_chain_then_61_08_then_get_response_08 [M1, M2, M28] |
| [unread] | If a command of the chain other than the last does not answer `9000` the chain stops, nothing more is sent, and that status is returned (also `61xx`, which is not followed on a non-final command). Settled by: ISO/IEC 7816-4 clause 5, command chaining (card error ends the chain) | SP 800-73-5 Part 2 Appendix A.4.1 Response 1 (`90 00` to each non-final command) and §3.2.4 (an interrupted chain has no effect); ISO/IEC 7816-4 clause 5 (not in corpus) | traffic::a_failing_intermediate_command_stops_the_chain_and_returns_its_status [M5]; traffic::a_failure_of_the_first_command_sends_nothing_more [M5]; traffic::an_intermediate_61xx_is_returned_not_followed_with_get_response [M5] |
| [ok] | Chaining is caller-controlled: `Chaining::Never` refuses data that needs it with `ChainingNotAllowed` and sends nothing, and still sends a command that fits | SP 800-73-5 Part 2 Table 2 (only commands marked "Yes" support chaining) | traffic::chaining_never_refuses_data_that_needs_it_and_sends_nothing [M10]; traffic::chaining_never_still_sends_a_command_that_fits [M27] |
| [ok] | A small `max_command` shrinks the chunk (100 gives 94 data bytes per command, leaving room for Lc and Le); no room for even one data byte is `CommandTooLarge` | CCID 1.1 §5.1 (`dwMaxCCIDMessageLength`) | traffic::an_extended_transport_with_a_small_command_limit_chains_in_smaller_chunks [M20, M22]; traffic::a_command_larger_than_the_transport_limit_with_no_room_for_a_chunk_is_too_large [M19]; exchange::tests::an_extended_command_over_max_command_is_too_large_not_an_encode_error [M22] |
| [ok] | The data of every response is concatenated in order, the chain's data comes only from the last command | SP 800-73-5 Part 2 Appendix A.4.1 (Response 1 "Absent", Response 2 first part, Response 3 second part) | sp800_73_vectors::table_24_chain_then_61_08_then_get_response_08 [M2] |

## `61xx` and GET RESPONSE

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `61xx` is followed by `CLA C0 00 00 xx` with Le = SW2, the data appended, until the status is not `61xx`; `61 08` then `00 C0 00 00 08` | SP 800-73-5 Part 2 Appendix A.3 (`61 08` then `00 C0 00 00 08`), Appendix A.4.1 Command 3 | sp800_73_vectors::table_24_chain_then_61_08_then_get_response_08 [M2]; traffic::a_status_that_is_not_61xx_ends_the_loop_whatever_data_came_first [M2] |
| [ok] | A 1,856-byte object delivered in 256-byte pieces is reassembled: 7 GET RESPONSE, six `00 C0 00 00 00` then `00 C0 00 00 40` (the case `piv-card` gets wrong) | SP 800-73-5 Part 2 §4.2.6 (`00 C0 00 00 00` then `00 C0 00 00 xx`); constructed from the object size | traffic::a_1856_byte_object_is_reassembled_from_256_byte_pieces [M2, M29] |
| [ok] | `61 00` means 256 (GET RESPONSE with wire Le `00`), `61 01` means 1 | SP 800-73-5 Part 2 Appendix A.6 Table 25 and §4.2.6 (`61 00` then `00 C0 00 00 00`) | traffic::sw2_zero_in_61_00_asks_for_256_and_61_01_asks_for_one [M29]; sp800_73_vectors::table_25_shape_61_00_then_00_c0_00_00_00_then_00_c0_00_00_a3_after_a_0c_command [M29] |
| [ok] | The number of GET RESPONSE is bounded by `Policy::max_get_response`; the bound is `GetResponseLimit`, a card that finishes on the last allowed one is not an error, and the default of 256 carries a 64 KiB object | design: layers.md §2; SP 800-73-5 Part 2 §4.2.6 (`61 00` is 256 bytes) | traffic::the_get_response_bound_is_reached_after_exactly_that_many_commands [M8]; traffic::a_card_that_finishes_on_the_last_allowed_get_response_is_not_an_error [M8]; traffic::the_default_bound_suffices_for_a_64_kib_object [M25] |
| [ok] | A caller's output buffer one byte too small is `OutputFull`, a buffer that exactly fits is enough, and an overflow in a later GET RESPONSE is also `OutputFull` | design: layers.md §2 | traffic::an_output_buffer_one_byte_too_small_is_output_full_and_one_exact_byte_is_enough [M11]; traffic::output_full_is_also_reported_when_a_later_get_response_overflows [M2]; exchange::tests::sink_refuses_a_piece_that_does_not_fit_and_keeps_what_it_has [M11] |
| [ok] | A status other than `9000` and not acted on is returned in the response, not as an error | SP 800-73-5 Part 2 §3.1.1 and §3.2.1 (the status-word tables) | traffic::a_status_other_than_9000_comes_back_as_a_status_not_an_error [M23] |
| [ok] | GET RESPONSE after a plain `00` command or a finished chain is `00 C0 ...`, never `10 C0 ...`: the chaining bit is cleared | SP 800-73-5 Part 2 Appendix A.3 and A.4.1 Command 3 (CLA `00`) | traffic::the_last_chained_command_follows_61xx_with_the_cla_of_a_finished_chain; traffic::get_response_follows_the_command_cla_with_the_chaining_bit_cleared [M9] |
| [ok] | After a `0C` secure-messaging command the standard shows GET RESPONSE with CLA `00`; `GetResponseCla::Fixed(0x00)` reproduces it, and the default `FollowCommand` sends `0C C0` (documented deviation) | SP 800-73-5 Part 2 §4.2.6 and Appendix A.6 Table 25 (`00 C0 00 00 00` after a command with CLA `0C`) | sp800_73_vectors::table_25_shape_61_00_then_00_c0_00_00_00_then_00_c0_00_00_a3_after_a_0c_command [M16]; traffic::a_fixed_get_response_cla_overrides_the_command_cla [M16]; sp800_73_vectors::following_the_command_cla_would_send_0c_c0_where_the_standard_shows_00_c0 |
| [unread] | For a CLA other than `00` and `0C` (for example `80`) GET RESPONSE echoes the command's CLA; CCID shows the echo as a reader option (`bClassGetResponse = FFh`). Settled by: ISO/IEC 7816-4 clause 5 (class byte) and clause 7 (GET RESPONSE) | CCID 1.1 §5.1 and §6.1.10 (`FFh` echoes the class byte of the APDU); ISO/IEC 7816-4 clause 7 (not in corpus) | traffic::get_response_follows_the_command_cla_with_the_chaining_bit_cleared [M9] |

## `6Cxx`

SP 800-73-5 Part 2 never mentions `6Cxx`; every row here is `[unread]`. CCID 1.1 §7.3 (T=0 case 2, "length not accepted by
the ICC") shows a reader resending the header with P3 = `XX` after `6C XX`, which is the same behaviour at a lower level.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [unread] | `6Cxx` on the final command is answered by resending the SAME command once with Le = SW2, `00` meaning 256 (wire `00`). Settled by: ISO/IEC 7816-4 clause 5 (status bytes `6C`), ISO/IEC 7816-3 (T=0) | ISO/IEC 7816-4 clause 5 (not in corpus); CCID 1.1 §7.3 (`6C XX` then the command with `XX`) | traffic::wrong_le_resends_the_same_command_with_the_corrected_le [M4]; traffic::wrong_le_with_sw2_zero_resends_with_le_256_which_is_wire_00 [M3, M4]; exchange::tests::le_from_sw2_maps_zero_to_256 [M3] |
| [unread] | A second `6Cxx` is `RepeatedWrongLe`, not a loop. Settled by: ISO/IEC 7816-4 clause 5 (the single retry is this crate's design) | ISO/IEC 7816-4 clause 5 (not in corpus) | traffic::a_second_wrong_le_is_an_error_and_is_not_retried [M6] |
| [unread] | `WrongLe::Report` turns the resend off and returns the `6Cxx` status; a command without Le is not resent either. Settled by: ISO/IEC 7816-4 clause 5 | ISO/IEC 7816-4 clause 5 (not in corpus) | traffic::wrong_le_resend_can_be_turned_off_and_then_the_status_is_returned [M15]; traffic::wrong_le_on_a_command_without_le_is_returned_not_resent [M13] |
| [unread] | On a chain only the last command gets the `6Cxx` resend, and a resent command that then answers `61xx` is followed with GET RESPONSE. Settled by: ISO/IEC 7816-4 clause 5 | ISO/IEC 7816-4 clause 5 (not in corpus) | traffic::the_last_chained_command_gets_the_wrong_le_resend_and_only_it [M4]; traffic::wrong_le_then_more_data_follows_get_response [M4] |
| [unread] | A `6Cxx` answering a GET RESPONSE is returned as the status with the data so far, not resent. Settled by: ISO/IEC 7816-4 clause 7 | ISO/IEC 7816-4 clause 7 (not in corpus) | traffic::wrong_le_answering_a_get_response_is_returned_with_the_data_so_far |
| [unread] | Resending after `6Cxx` re-executes the command unless the card rejected it before acting; the corpus does not say which. Settled by: ISO/IEC 7816-3 (T=0) and -4 | ISO/IEC 7816-4 clause 5 (not in corpus) | none: documented in the README (idempotence) and turned off with `WrongLe::Report` |

## Open

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | Secure messaging: wrapping and unwrapping (`0C`/`1C`, the MAC chaining value, response chaining under SM) is not done; only the GET RESPONSE class for `0C` is configurable | SP 800-73-5 Part 2 §4 | none |
| [open] | A T=0/T=1 engine for character and TPDU level readers (procedure bytes, ENVELOPE, WTX, T=1 blocks) is not built; the crate drives whole APDUs only | ISO/IEC 7816-3 (not in corpus); CCID 1.1 §7.4 | none |
| [open] | No real transport implements `Transmit` (`pcsc-transport`, `ccid-usb`); the only transport is the scripted test mock | design: layers.md §2 | none |
| [open] | No trace from a real reader: every vector is constructed or taken from the standard's worked examples, whose elided bytes are filled with constructed ones | none | none: no device trace in the corpus |
| [open] | CCID exchange-level discovery: nothing sets `reader_resolves` from `dwFeatures` (`ccid-proto` decodes it); a real CCID transport must set it from the descriptor | CCID 1.1 §5.1 `dwFeatures` | none |
| [open] | Chains use short chunks of at most 255 bytes even on an extended-capable transport | ISO/IEC 7816-4 clause 5 (not in corpus) | none |
| [open] | The crate builds on Rust 1.85 (the declared MSRV): only stable 1.99 is installed; it avoids let chains by hand, which is not a test | docs/msrv.md | none |
| [open] | The crate is built for the host target only; `no_std` is declared by `#![no_std]` and not checked by a build for a bare-metal target | none | none |
