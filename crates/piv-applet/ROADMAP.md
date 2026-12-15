# piv-applet roadmap fragment

Sources: NIST SP 800-73-5 Part 1 and Part 2 (July 2024), read through the `primarysource` `nist_*` tools and cited
`SP 800-73-5 Part 2 §x`; ISO/IEC 7816-3:2006, read through `iso_*` and cited `ISO/IEC 7816-3:2006 §x`. ISO/IEC 7816-4
is not served by `primarysource`; a row that needs it is `[open]` and says so.
Design: `docs/design/piv-applet.md`. This is rung V1 of the virtual smart card ladder: SELECT, and GET DATA for the
CHUID and for empty objects. Nothing else is built.

Status: `[ok]` the named test exists, passes, and failed when the code it covers was deliberately broken (the
mutation is named in the Test cell). `[open]` not done, or built on a word or value that no source read could
confirm (the cell says which). `[unread]` is not used: a row whose source could not be read stays `[open]`.

Test = `file::function` under `tests/`. Every byte string in the tests is CONSTRUCTED from the command syntax of
Part 2 §3.1.1 and §3.1.2 (Part 2 Appendix A holds no SELECT or GET DATA trace of the PIV application); the host peer
is `apdu-exchange::exchange` over an in-memory `Transmit`, so the applet sees encoded bytes only.

## SELECT and GET DATA

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | SELECT with the full AID `A0 00 00 03 08 00 00 10 00 01 00` (P1 `04`, P2 `00`) selects the application and returns `90 00` | SP 800-73-5 Part 2 §3.1.1 (syntax, "SHALL be selected by providing its application identifier"); Part 1 §2.2 (the AID) | host_peer::select_by_full_aid_returns_the_application_property_template [broke: AID check always true; `select_of_another_aid_is_6a82_and_changes_nothing` failed] |
| [ok] | SELECT with the right-truncated AID selects it too, and the response still carries the complete AID with its version | SP 800-73-5 Part 2 §3.1.1; Part 1 §2.2 | host_peer::select_by_the_right_truncated_aid_returns_the_complete_aid [broke: template written from the truncated AID; failed] |
| [ok] | The response of SELECT is tag `61` holding `4F` (the complete AID) and `79` | SP 800-73-5 Part 2 §3.1.1, Tables 3 and 4 | host_peer::select_by_full_aid_returns_the_application_property_template [broke: AID copied from the truncated constant; failed] |
| [open] | The value of the `4F` inside tag `79`: the applet writes the RID `A0 00 00 03 08`. UNVERIFIED: Table 4 says only "See Sec. 2.2, Part 1", and §2.2 does not say which part of the AID a `79` template carries. The optional and conditional tags `50`, `5F50` and `AC` are not returned | SP 800-73-5 Part 2 §3.1.1, Table 4 | host_peer::select_by_full_aid_returns_the_application_property_template pins the choice, not its correctness |
| [ok] | SELECT of any other AID answers `6A 82` and leaves the selection as it was | SP 800-73-5 Part 2 §3.1.1 (response table `6A 82` "Application not found"; invalid AID: "SHALL remain the currently selected application") | host_peer::select_of_another_aid_is_6a82_and_changes_nothing [broke: AID check always true; failed] |
| [open] | SELECT with P1 or P2 other than `04` and `00` answers `6A 82`. The SELECT table lists no word for it; `6A 86` (Part 1 Table 7) would also fit | SP 800-73-5 Part 2 §3.1.1 (syntax; table has only `6A 82` and `90 00`) | none: the choice is not pinned by a test |
| [ok] | GET DATA of the CHUID, tag list `5C 03 5F C1 02`, returns `53 L value` and `90 00`; the CLA is `00` and P1 P2 are `3F FF` | SP 800-73-5 Part 2 §3.1.2 (syntax, Table 6, "BER-TLV with the tag '53'"); Part 1 §4.2, Table 3 (`5FC102`) | host_peer::get_data_chuid_is_tag_53_around_the_value [broke: `53` length off by one; failed with the empty-object test] |
| [ok] | GET DATA of an object that exists and is empty returns `53 00` | SP 800-73-5 Part 1 §4.1.1 ("created but not used SHALL be set to zero-length value"); Part 2 §3.1.2 | host_peer::get_data_of_an_empty_object_is_53_00 [broke: `53` length off by one; failed] |
| [open] | A value of 128 to 250 bytes is written with the BER length `81 L`. UNVERIFIED against the standard of BER: ITU-T X.690 was not read this session (its index needs rebuilding); Part 2 §3.1.2 says only "BER-TLV" | SP 800-73-5 Part 2 §3.1.2 (BER-TLV) | host_peer::a_long_value_uses_the_81_length_form [broke: `82` for `81`; failed] pins the choice, not its correctness |
| [ok] | GET DATA of an object the card does not hold (a real tag or not) is `6A 82` | SP 800-73-5 Part 2 §3.1.2 (`6A 82` "Data object not found") | host_peer::an_object_the_card_does_not_hold_is_6a82 [broke: every listed tag served as empty; failed] |
| [ok] | GET DATA of a held object whose contact read rule is not "Always" is `69 82` | SP 800-73-5 Part 2 §3.1.2 (`69 82` "Security status not satisfied"); Part 1 Table 2 (via `piv-model`) | host_peer::an_object_that_needs_the_pin_is_6982_even_when_held [broke: access check disabled; failed] |
| [open] | Only objects returned inside tag `53` are served; Discovery (`7E`) and the BIT Group Template (`7F61`) are not, because their empty form is not stated | SP 800-73-5 Part 2 §3.1.2 (response syntax: "for the 0x7E ... and 0x7F61" is a separate form) | none: stated in the doc comment of `with_empty_objects`; no test |
| [open] | GET DATA before any SELECT answers `6A 82`. UNVERIFIED: Part 2 defines no word for a command sent to an unselected application | SP 800-73-5 Part 2 §3 (silent) | host_peer::get_data_before_select_is_refused [broke: selection check disabled; failed] pins the choice, not its correctness |
| [open] | GET DATA with P1 P2 other than `3F FF` answers `6A 86`, and a malformed tag list `6A 80`. The GET DATA table lists neither; both come from Part 1 Table 7 | SP 800-73-5 Part 2 §3.1.2 (table: `61 xx`, `69 82`, `6A 82`, `90 00` only); Part 1 §5.6, Table 7 | host_peer::a_malformed_get_data_has_the_part_1_table_7_words pins the choice, not its correctness |
| [ok] | A Le smaller than the response is answered `6C xx` with the exact length, and `exchange` resends once and gets the data | ISO/IEC 7816-3:2006 §12.2.1, Table 14 (`6C XY`); SP 800-73-5 Part 2 itself never uses `6C xx` and always gives Le `00` | host_peer::a_short_le_gets_6cxx_and_exchange_resends_with_the_exact_length [broke: `6C` branch disabled; failed] |
| [ok] | `reset` returns to "nothing selected" | SP 800-73-5 Part 2 §3.1.1 (selection is state) | host_peer::reset_deselects [broke: `reset` a no-op; failed] |

## Everything else is refused

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | VERIFY, CHANGE REFERENCE DATA, RESET RETRY COUNTER, GENERAL AUTHENTICATE, PUT DATA and GENERATE ASYMMETRIC KEY PAIR answer `6A 81` "Function not supported", and change no state | SP 800-73-5 Part 2 §3.2.1, §3.2.2, §3.2.3, §3.3.1, §3.3.2 (each response table lists `6A 81`); Part 1 Table 7 | host_peer::every_other_piv_command_is_6a81 [broke: `6A 82` instead; failed] |
| [open] | The same word for GENERAL AUTHENTICATE, whose table (§3.2.4) lists `61 xx`, `69 82`, `6A 80`, `6A 86` and `90 00` but not `6A 81` | SP 800-73-5 Part 2 §3.2.4 | host_peer::every_other_piv_command_is_6a81 covers INS `87` but cannot say the table is silent |
| [ok] | CLA `0C` and `1C` (secure messaging) are answered `68 82` "Secure messaging not supported" | SP 800-73-5 Part 2 §4.2.7 | host_peer::secure_messaging_is_6882_and_an_unknown_instruction_6d00 [broke: SM branch disabled; failed] |
| [ok] | An instruction byte that is none of the eight PIV commands, GET RESPONSE `C0` included, is `6D 00` | ISO/IEC 7816-3:2006 §12.2.1, Table 14 (`6D00`); SP 800-73-5 Part 2 §3, Table 2 lists the eight | host_peer::secure_messaging_is_6882_and_an_unknown_instruction_6d00 [broke: `6A 81` instead; failed] |
| [open] | A CLA that the command's syntax does not allow (the chaining class `10` on GET DATA) is `6E 00`. UNVERIFIED: `6E00` is not in ISO/IEC 7816-3:2006 §12.2.1 and ISO/IEC 7816-4 is not served | ISO/IEC 7816-4 (not read) | host_peer::chaining_class_on_a_command_that_does_not_chain_is_6e00 pins the choice, not its correctness |
| [ok] | A command APDU that matches no ISO case is answered `67 00` | ISO/IEC 7816-3:2006 §12.2.1, Table 14 (`6700` wrong length); `apdu-core` `Command::parse` (cases of §12.1.3) | host_peer::a_malformed_apdu_is_6700 [broke: `67 01`; failed] |
| [ok] | A response that does not fit the caller's buffer is an error, not a panic or a truncated write | design: `piv-applet.md` §4 | host_peer::a_buffer_too_small_for_the_response_is_an_error_not_a_panic [broke: the size check in `Response::encode_into` removed; the test panicked] |
| [ok] | A configured CHUID value over 250 bytes is refused, so every response fits 256 data bytes and no GET RESPONSE buffer is needed | design: `piv-applet.md` §4 (crate rule) | host_peer::a_value_over_the_limit_is_refused_at_configuration [broke: limit 1000; failed] |
| [open] | The commands built in later rungs: VERIFY and the retry counter (V2), GET RESPONSE of a pending buffer (V2), `KeyBackend`, GENERAL AUTHENTICATE with chaining and roll-back, GENERATE ASYMMETRIC KEY PAIR (V3) | SP 800-73-5 Part 2 §3.2, §3.3 | none: not built |
| [open] | The applet is checked against a real card trace or a real PIV client | none | none: every vector is constructed from the syntax tables |
| [open] | The bytes of the standard were read from a rendered page | none | none: read through the `nist_*` text tools only; the GET DATA, GENERAL AUTHENTICATE and GENERATE response tables came out with SW1 and SW2 cells shifted between rows and were reassembled by reading order |
