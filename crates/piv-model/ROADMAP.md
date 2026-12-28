# piv-model roadmap

Status: `[ok]` the named test exists, passes, and failed when the code it covers was broken (see the mutation
list below); `[unread]` the test passes but the anchor could not be read cleanly; `[open]` not done. Tests live in
`tests/<file>.rs` unless a module path is given. "P1" and "P2" are SP 800-73-5 Parts 1 and 2.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | PIV AID is `A0 00 00 03 08 00 00 10 00 01 00`, RID `A0 00 00 03 08` | P1 §2.2 | `wire::aid_rid_and_truncated_aid` |
| [ok] | The AID anchor is P1 §2.2, not Part 2 (claim 1 of the old piv-card ROADMAP: the bytes are right, the anchor was wrong; P2 §3.1.1 only refers to P1 §2.2) | P1 §2.2; P2 §3.1.1 | `wire::aid_rid_and_truncated_aid` (the doc comment of `PIV_AID` carries the anchor) |
| [ok] | Right-truncated 9-byte AID `A0 00 00 03 08 00 00 10 00` | P1 §2.2 | `wire::aid_rid_and_truncated_aid`, `wire::select_headers` |
| [ok] | Discovery AID element is `4F 0B` + the AID (11 bytes), not Table 19's "12" | P1 §3.3.2, Table 19 | `wire::discovery_aid_element_is_4f_0b_and_the_aid` |
| [ok] | 36 objects: 7 mandatory, 2 conditional, 27 optional | P1 §3, §4.2 | `objects::object_table_has_36_entries_with_7_2_27_by_requirement` |
| [ok] | Tags, container IDs and OIDs pairwise distinct | P1 Tables 2, 3 | `objects::tags_container_ids_and_oids_are_pairwise_unique` |
| [ok] | Every row of the object table (tag, container, OID, M/O/C, read access) equals an independent transcription from `pdftotext -raw`; guards the `-layout` row shift | P1 §3.5 Table 2; §4.2 Table 3 | `objects::every_row_of_tables_2_and_3_matches` |
| [ok] | CHUID is `5FC102` (container `3000`), not `5FC107` | P1 §4.3 text; Table 3 | `objects::chuid_tag_is_5fc102_and_not_the_layout_text_5fc107` |
| [ok] | Certificate objects map to key references: `5FC101`=9E, `5FC105`=9A, `5FC10A`=9C, `5FC10B`=9D, both directions | P1 App. A Table 8 (row names carry the key reference) | `objects::certificate_objects_map_to_the_key_references_the_standard_names`, `references::certificate_objects_per_key` |
| [ok] | Retired slot n: key ref `0x81+n`, tag `5FC10C+n`, container `0x1000+n`, OID `...16.n`; checked at 1 and 20 and against a literal table; `5FC10C` is the Key History Object, not retired 1 | P1 Tables 3, 5, 8 (the rule is an observation about the rows) | `objects::retired_slot_arithmetic_holds_at_both_ends_and_between` |
| [ok] | OIDs of Iris, BIT Group, SM Certificate Signer and Pairing Code are `2.16.840.1.101.3.7.2.16.21` to `.24` (read from their own rows of raw Table 3; the design had derived them by count) | P1 Table 3 | `objects::the_four_last_oids_read_from_their_rows_of_table_3` |
| [ok] | GET DATA Lc = 2 + tag length: 5, 3 for `7E`, 4 for `7F61` | P2 §3.1.2 footnote 6 | `objects::tag_list_lc_is_5_for_three_byte_tags_3_for_7e_and_4_for_7f61`, `wire::get_data_headers` |
| [ok] | `7E` and `7F61` come back under their own tag, everything else in `53` | P2 §3.1.2 | `objects::only_7e_and_7f61_are_their_own_response_tag` |
| [ok] | `from_tag` inverts `tag` for all 36 and rejects other tags | P1 Table 3 | `objects::from_tag_inverts_tag_for_every_object_and_rejects_others` |
| [ok] | Key references (`04`, `82`-`95`, `9A`-`9E`) and authentication references (`00`, `80`, `81`, `96`-`98`) are separate spaces | P1 §5.1 Tables 4, 5 | `references::key_references_and_auth_references_are_separate_spaces` |
| [ok] | Every defined reference has b7 and b6 clear | P1 §5.1 | `references::every_defined_reference_has_b7_and_b6_clear` |
| [ok] | Only `04`, `9A`, `9C`, `9D`, `9E` can be generated | P2 §3.3.2 | `references::only_five_references_can_be_generated` |
| [ok] | Key security conditions (Table 5) and authentication reference conditions (Table 4, key reference/type/condition columns) | P1 §5.1 Tables 4, 5 | `references::key_security_conditions`, `references::auth_reference_kinds_and_conditions` |
| [ok] | Algorithm identifiers `00 03 05 06 07 08 0A 0C 11 14 27 2E`; reserved values rejected; `05`=RSA 3072, `07`=RSA 2048 | SP 800-78-5 §6.2 Table 9 | `algorithms::algorithm_bytes_match_table_9_and_reserved_values_are_rejected` |
| [ok] | ECC point length 65 (P-256) and 97 (P-384); RSA modulus 128/256/384 bytes | P2 §3.3.2 Table 13; SP 800-78-5 Table 9 | `algorithms::point_lengths_and_modulus_lengths` |
| [unread] | 3-key Triple DES is 192 bits and a P-384 coordinate is 48 bytes: both are derived, not printed. Re-read 2026-12: Table 9 and §3.1 (footnote 3: Keying Option 1, three unique keys) print no size for 3TDEA, and Part 2 prints a 32-byte coordinate only for P-256 (App. A.5.2.1.1) and the 97-byte point for P-384 (§3.3.2, Table 13). No sentence to anchor either figure to; both are asserted as constructed arithmetic and stay `[unread]` rather than `[ok]` | SP 800-78-5 §3.1, Table 9; P2 §3.3.2, Table 13 | `algorithms::families_key_bits_and_deprecation` (3DES 192, constructed), `algorithms::point_lengths_and_modulus_lengths` |
| [ok] | Per-key, per-era algorithm permissions, including 9E asymmetric and symmetric rows | SP 800-78-5 §6.3 Table 10 | `algorithms::table_10_permissions`, `algorithms::card_authentication_has_a_symmetric_row` |
| [ok] | Mechanism ids `05 07 11 14` only; RSA takes an exponent, ECC does not | P1 §5.3 Table 6 | `algorithms::mechanism_ids` |
| [ok] | Note on `9E`: "Exponentiation SHALL NOT be allowed on keys 9A, 9C, and 9E" is about tag `85` (ECDH); no rule here forbids RSA on `9E` | P2 §3.2.4 Table 7 and the sentence after it | `algorithms::card_authentication_key_is_not_barred_from_rsa_by_this_crate`, `wire::ecdh_on_9d_uses_p1_11_p2_9d_and_tag_85` |
| [ok] | `61 xx` and `63 CX` are families; `63 00` is not `63 C0` | P1 §5.6 Table 7 | `status::status_families_and_63_00_versus_63_c0` |
| [ok] | Each Table 7 row has its own kind; `6A 82` is one kind | P1 §5.6 Table 7 | `status::every_table_7_row_has_its_own_kind` |
| [ok] | Per-command status sets differ (SELECT, GET DATA, VERIFY, CHANGE, RESET, GA, PUT, GENERATE, key establishment) | P2 §3.1.1, §3.1.2, §3.2.1 to §3.2.4, §3.3.1, §3.3.2, §4.1.8 | `status::per_command_sets_differ` |
| [ok] | Secure messaging status set `68 82, 69 82, 69 87, 69 88, 90 00` | P2 §4.2.7 | `status::secure_messaging_status_set` |
| [ok] | INS bytes and CLA values of the commands | P2 §3.1 to §3.3 | `status::ins_bytes`, `status::cla_values`, `wire::verify_header_for_the_application_pin` |
| [ok] | VERIFY, GET DATA and SELECT header bytes | P2 §3.2.1, §3.1.2, §3.1.1 | `wire::verify_header_for_the_application_pin`, `wire::get_data_headers`, `wire::select_headers` |
| [ok] | CertInfo is `0x00` or `0x01` only; bit 1 means gzip; other bits SHALL be 0. Anchor is P1 Appendix A, after Table 40 (not Part 2: claim 9 of the old ROADMAP, which looked in Part 2) | P1 App. A after Table 40 | `wire::cert_info_accepts_only_00_and_01` |
| [ok] | Certificate object inner tags `70`, `71`, `72`, `FE` in that order; `71` is CertInfo and `70` the certificate | P1 App. A Tables 11, 16 to 18, 21 to 40 | `wire::certificate_object_tags_in_order` |
| [ok] | `53 00` is an empty object. Anchor is P1 §4.1.1 (pre-issuance objects "SHALL be set to zero-length value") with P2 §3.1.2 for the `53` wrapper, not a Part 2 statement (claim 10 of the old ROADMAP). Only the pre-issuance case is in the standard | P1 §4.1.1; P2 §3.1.2 | `wire::empty_object_is_53_00` |
| [ok] | PIN Usage Policy: b8, b2, b1 of the first byte rejected; bits 7 to 3 as named | P1 §3.3.2 | `wire::pin_usage_policy_bits` |
| [ok] | Table 1, all twelve rows and five check-mark columns (PIV Card Application PIN, Global PIN, OCC, VCI, Pairing Code Required). The check marks are Wingdings glyphs dropped by both text extractions; read from the PDF by x position (174, 260, 312, 357, 413) with a `pypdf` visitor. Every row agrees with the bit meanings of §3.3.2; "Pairing Code Required" is VCI and not bit 3. No other first byte is a row | P1 §3.3.2 Table 1 | `wire::table_1_every_row_and_every_check_mark`, `wire::pin_usage_policy_bits` |
| [ok] | PIN is 6 to 8 ASCII digits, padded with `FF` to 8 bytes | P2 §2.4.3 | `wire::pin_is_padded_with_ff_to_eight_bytes`, `pin::tests::pad_pin_rejects_bad_lengths_and_non_digits` |
| [ok] | Data model number `0x10`, version `0x01` | P1 §3.1.1; App. A | `wire::data_model_numbers` |
| [ok] | GENERATE response: tag `86` L 65 or 97; tags `7F49`, `81`, `82`, `AC` | P2 §3.3.2 Tables 11 to 13 | `wire::generate_ec_response_point_tag_and_length` |
| [ok] | ECDH on `9D`: P1 `11`, P2 `9D`, point in tag `85`, 32-byte shared secret | P2 App. A.5.2.1.1 | `wire::ecdh_on_9d_uses_p1_11_p2_9d_and_tag_85` |
| [ok] | Retry counter ("10 or lower" for `00`, `80`, `96`, `97`; "Issuer Specific" for `81`, `98`) and number of unblocks ("Platform Specific" for `00`, "Issuer Specific" for the rest). Read from the raw extraction, where the rows of `96`, `97`, `98` are contiguous; the `-layout` extraction shifts them. Table 4 prints "Issuer Specific" for `98` while P2 §3.2.1 footnote 7 says the pairing code has no retry counter: the crate returns Table 4 from `retry_limit()` and the footnote from `has_retry_counter()` (`false` for `98`). Settled as far as the text allows: P2 §3.2.1.3 answers a wrong pairing code with `63 00`, never `63 CX`, which agrees with the footnote, but both are normative text and none says which governs, so both are exposed | P1 Table 4; P2 §3.2.1 fn 7, §3.2.1.3 | `references::auth_reference_retry_and_unblock_cells`, `references::pairing_code_has_no_retry_counter_while_table_4_prints_issuer_specific` |
| [ok] | Container minimum capacities of all 36 containers, keyed by container ID | P1 Table 8 | `containers::every_capacity_of_table_8_matches` |
| [ok] | Elements of every container (tag, type, "Max. Bytes", "0 or N", optional or conditional, recommended-length footnote). The glued digits are separable in the PDF: a footnote marker is a 6.5 pt run, a figure a 10 pt run, read with a text-run extractor (`pypdf` visitor). Table 8 cells carry no marker. `185619` is 1856, `281618` is 2816, `400020` is 4000, `1270421` is 12704, `710030` is 7100, and Table 20 "124" is 1 | P1 Tables 9 to 44 | `containers::element_tables_9_to_15_match`, `containers::element_tables_19_to_44_match` |
| [ok] | Tables 39 and 40: the figure 1856 is clean; where the footnote marker belongs the PDF has a bold Calibri Word field error ("Error! Bookmark not defined."), while Table 38 prints a plain marker `28`. No footnote text is attached to these two cells, so the standard does not say whether 1856 is a recommended length and the crate says `MaxBytesNote::Unread` rather than copying the neighbours. Settled as unreadable in the source, not as a gap in the crate | P1 Tables 38 to 40 | `containers::element_tables_19_to_44_match` (mutation: 19 and 20 given the recommended note) |
| [ok] | Capacity equals the sum of element maxima for the CCC, CHUID, four certificates and retired certificates, and does not for Fingerprints (4006 against 4000) and Key History (128 against 120): a cross-check that no digit is mis-split, constructed, not a rule of the standard | P1 Tables 8 to 20, 43 | `containers::capacity_equals_the_element_sum_where_the_tables_agree` |
| [ok] | EDC is the last element, type LRC, length 0, at most one per container (constructed from the tables) | P1 Tables 9 to 44; note after Table 10 | `containers::error_detection_code_is_last_and_empty` |
| [ok] | Contactless column: SELECT, GET DATA yes; VERIFY "SM or VCI" (Note 1); CHANGE REFERENCE DATA VCI; RESET RETRY COUNTER, PUT DATA, GENERATE ASYMMETRIC KEY PAIR no (answered `6A 81`); GENERAL AUTHENTICATE yes after a VCI for PIN or OCC keys (Note 2). Contact is yes for all. Key establishment is not a row of Table 2 (`None`) | P2 §3, Table 2, Notes 1, 2 | `status::contactless_availability_of_table_2` |
| [ok] | Cipher suites CS2 and CS7: identifier `27`/`2E`, channel strength 128/192, session keys AES-128/AES-256 (16/32 bytes), P-256/P-384, SHA-256/SHA-384, nonce 16/24 bytes, KDF output 512/1024 bits. Read from the raw text of Table 18 and §4.1.6. Four session keys filling the KDF output is a constructed cross-check | P2 §4.1.4 Table 18; §4.1.6; §4.1.3 Table 17 | `secure_messaging::table_18_cipher_suites`, `secure_messaging::from_algorithm_id_is_the_inverse_and_rejects_every_other_identifier`, `secure_messaging::constructed_four_session_keys_fill_the_kdf_output` |
| [ok] | Key establishment pieces and secure messaging framing: INS `87`, P2 `04`, CBH `00`, IDs 8 bytes, GUID 16, AuthCryptogram 16, "KC_1_V"; Table 21 tags `87 8E 97 99`; MCV and counter initial values, response counter MSB `80`, padding `80` and indicator `01`, MAC header padding (12 bytes), C-MAC 8 of 16 bytes (10-byte TLV), Le TLV 3, status TLV 4 | P2 §4.1.7, §4.1.8, §4.2 to §4.2.6, Table 21 | `secure_messaging::key_establishment_header_pieces`, `secure_messaging::table_21_secure_messaging_tags`, `secure_messaging::framing_constants_of_section_4_2` |
| [ok] | CVC formats: tag `7F21`; inner tags in the order `5F29 42 5F20 7F49 5F4C 5F37`; profile `80`, IIN 8 bytes, subject 16 (CICC) or 8 (Intermediate), role `00` or `12`, ECDH OID bytes, signature OIDs. Table 19 prints ECDSA for CICC and Table 20 RSA with SHA-256 for the Intermediate CVC; both kept as printed. §4.1.5 says "Table 15" where Table 19 is meant | P2 §4.1.5, Tables 19, 20 | `secure_messaging::tables_19_and_20_certificate_formats` |
| [open] | The secure messaging protocol itself: the client and card steps, the KDF `OtherInfo` strings, CMAC and AES, ECDH, building and checking a command or response. Left open: a protocol needs cryptography, and this crate is `no_std`, dependency-free and holds no I/O; the constants it would need are above | P2 §4.1.1, §4.1.2, §4.1.6, §4.2 | none |
| [ok] | Part 3 entry points (11, in Table 1 order, with their group) and the return codes of each, by name; the standard gives no numeric codes | P3 §3, Table 1; §3.1.1 to §3.4.2 | `client::table_1_entry_points_and_groups`, `client::return_code_lists_of_every_entry_point`, `client::every_code_is_listed_somewhere_and_ok_is_first` |
| [ok] | `PIV_INSUFFICIENT_BUFFER` is on exactly the four entry points with an output buffer that say so (select, get data, crypt, generate key pair) | P3 §3.2.1, §3.2.3.1, §3.3.1, §3.4.2 | `client::insufficient_buffer_belongs_to_the_four_entry_points_with_an_output_buffer` |
| [ok] | Stated SHALLs: `pivCrypt` with key reference `04` returns `PIV_INVALID_KEYREF_OR_ALGORITHM`; a zero-length object from `pivGetData` is `PIV_DATA_OBJECT_NOT_FOUND`; login without SM is `PIV_SECURITY_CONDITIONS_NOT_SATISFIED`; only `pivPutData` and `pivGenerateKeyPair` are contact-only (`PIV_FUNCTION_NOT_SUPPORTED`); only `pivEstablishSecureMessaging` is optional without SM; buffer 2048; version strings | P3 §3.1.1, §3.1.2, §3.2.3, §3.2.3.1, §3.3.1, §3.4 | `client::stated_rules_of_the_client_api` |
| [ok] | Connection description tags (`7F21`; `81` to `86`, `90` to `93`) and the three worked examples of §3.1.2, whose length bytes equal the element sums | P3 §3.1.2, Table 2 | `client::table_2_connection_description_tags`, `client::worked_connection_descriptions_of_section_3_1_2` |
| [ok] | Authenticator template `67` holds `81` (reference data) and `83` (key reference), both mandatory | P3 §3.2.3, Table 3 | `client::table_3_authenticator_template_tags` |
| [ok] | The `pivConnect` and `pivPutData` return-code lists, read from the raw extraction, where they are in place (the `-layout` extraction displaced them): `pivConnect` PIV_OK, CONNECTION_DESCRIPTION_MALFORMED, CONNECTION_FAILURE, CONNECTION_LOCKED; `pivPutData` seven names after its parameters. Cross-references: "Part 2, Table 3" (application properties) is right (P2 Table 3 is the property template); "Part 1, Table 7" for the mechanism (§3.4.2) is stale, Table 7 of Part 1 is the status words and the mechanism identifiers are Table 6. The crate's mechanism ids follow Table 6 | P3 §3.1.2, §3.4.1, §3.4.2; P1 Tables 6, 7 | `client::return_code_lists_of_every_entry_point` (mutations: `pivPutData` and `pivConnect` lists reordered) |
| [ok] | Build and test on the 1.85 toolchain | `docs/msrv.md` | `cargo +1.85.0 test -p piv-model` passes (run by hand on 2026-11-13; the `msrv` job of GitHub Actions run 43543617695 on `main`, 2026-11-14, ran `cargo test` on 1.85 for the workspace and concluded success) |
| [ok] | SELECT response: tag `61` with `4F` and `79` (holding `4F`) mandatory, `50`, `5F50` and `AC` (repeated one-byte `80`, `06` of value `00`) read and written in the order of Table 3; a missing, repeated (`AC` included) or badly sized listed object is refused, and an empty AID is not written. The `4F` values are not compared with the PIV AID | P2 §3.1.1, Tables 3 to 5 | `templates::constructed_apt_of_the_applet_is_read_and_written_back`, `templates::constructed_apt_with_every_object_of_tables_3_and_5`, `templates::constructed_apt_skips_unlisted_objects_and_refuses_bad_ones`, `templates::constructed_apt_with_two_algorithm_templates_is_refused`, `templates::an_empty_aid_is_not_written` |
| [ok] | Crate policy: a data object the property template's tables do not list is skipped, at each level, its tag one to three bytes | P2 §3.1.1 (silent) | `templates::constructed_apt_skips_unlisted_objects_and_refuses_bad_ones`, `templates::constructed_apt_skips_unlisted_tags_of_two_and_three_bytes` |
| [ok] | Dynamic authentication template, command and response: tag `7C` with `80`, `81`, `82`, `85`, an empty one being a request. Table 7 prescribes no order; `write` follows the examples of Appendix A.1 to A.5 (`82 00` before `81` or `85` when there is no witness) | P2 §3.2.4, Table 7; App. A.1 to A.5 | `templates::standard_administration_key_exchanges`, `templates::standard_signature_and_ecdh_templates`, `templates::constructed_orders_with_a_challenge_and_an_exponentiation`, `templates::constructed_authentication_templates_that_are_refused_or_tolerated` |
| [ok] | The secure messaging key establishment command is `81` then `82 00`, written by `write_key_establishment` | P2 §4.1.8; App. A.6, Table 25 | `templates::standard_key_establishment_command_puts_the_challenge_first`, `templates::constructed_orders_with_a_challenge_and_an_exponentiation` |
| [ok] | The second command of Table 23 prints `7C 24` over 38 bytes of objects (its Lc disagrees too); this crate writes `7C 26` and refuses the printed length | P2 App. A.2, Table 23 | `templates::standard_mutual_authentication_second_command_and_its_printed_length` |
| [ok] | Public key template `7F49` for the mechanism asked for: RSA `81` modulus of exactly 256 or 384 bytes and non-empty `82`; ECC `86` of 65 or 97 bytes starting `04`; objects of the other family refused | P2 §3.3.2, Tables 12, 13; P1 §5.3, Table 6 | `templates::constructed_public_keys_of_every_mechanism`, `templates::constructed_public_keys_that_do_not_fit_the_mechanism` |
| [ok] | Builders write into the caller's buffer, take the shortest length form, write nothing when the buffer is short and refuse more than 65535 bytes (crate limit) | P2 §3.1.1, §3.2.4, §3.3.2 | `templates::constructed_length_forms_change_at_128_and_256_bytes`, `templates::builders_write_nothing_when_they_refuse`, `templates::builders_refuse_values_and_templates_over_65535_bytes`, `templates::control_references_that_would_not_be_read_back_are_not_written` |
| [ok] | `00` and `FF` may surround a template and are refused inside it; a tag field is one to three bytes, with `00` to `1E` and `80` invalid as second byte | ISO/IEC 7816-4:2005 §5.2.2.1 | `templates::constructed_padding_surrounds_a_template_but_does_not_enter_it`, `templates::constructed_apt_skips_unlisted_tags_of_two_and_three_bytes` |
| [ok] | Crate policy: length forms short and `81` to `84`, minimal or not; nothing but padding after the template. `FF` is taken as padding without looking for a card that declares it a tag | P2 §3 (silent on length forms); ISO/IEC 7816-4:2005 §5.2.2.1 | `templates::constructed_three_and_four_byte_length_fields_are_read`, `templates::constructed_authentication_templates_that_are_refused_or_tolerated` |
| [ok] | Control reference template of GENERATE ASYMMETRIC KEY PAIR, built and parsed: `AC` with `80` (mandatory, one of the four mechanisms) and `81` (the parameter: an RSA public exponent, big-endian; the ECC mechanisms take none). Crate policy: either order is read and `80 81` is written; a missing, repeated or unlisted object, an unknown mechanism, and a `81` that is empty or goes with ECC are refused, and the builder writes neither of the last two. The exponent's value is not checked | P2 §3.3.2, Table 11; P1 §5.3, Table 6 | `templates::constructed_control_references_of_every_mechanism`, `templates::constructed_control_references_that_are_refused`, `templates::control_references_that_would_not_be_read_back_are_not_written` [M580 to M591, M596] |
| [ok] | RSA public exponent as applications process it: odd, at least 65537, less than 2^256. A check beside the parsers, `rsa_exponent_in_range`, not a refusal: GENERATE returns the public key once, so a host that refused it would lose it. PIV keys are generated with 65537 exactly, which `piv-applet` requires of a command | SP 800-78-5 §3.1; §6.2, Table 9 | `templates::constructed_rsa_exponents_at_the_edges_of_the_range` |
| [ok] | `27` or `2E` but not both in the property template's `AC`: `ApplicationProperties::secure_messaging_suite` refuses both. `parse` reads such a template and `write` writes it, so that a card which breaks the rule stays usable for everything but secure messaging. That `AC` is present when secure messaging is supported cannot be checked from the template | P2 §3.1.1, Tables 3 and 5; §4.1.4, Table 18 | `templates::constructed_secure_messaging_suite_of_the_property_template` |
| [open] | The point lying on the curve: not checked. The sections read ask no parser of the GENERATE response to check it (partial public-key validation is a step of the secure messaging protocol and of the CVC signer), and it needs field arithmetic that this crate does not hold | P2 §3.3.2, Tables 12 and 13; §4.1.2 (C4), §4.1.5 | none |
| [open] | The value lengths inside `7C`: not checked here. Table 7 states none, the lengths depend on the algorithm and key in P1 and P2, which are outside the template, and the lengths printed in Appendix A belong to worked examples. `piv-applet` checks the lengths of what it is asked | P2 §3.2.4, Table 7; App. A | none |

## Mutation proofs

Each mutation was applied to the source alone, `cargo test -p piv-model --no-fail-fast` was run, the failing
tests were noted, and the source was restored (a `diff -r` against a copy confirmed the restore). Every mutation
below made at least one test fail.

- CHUID tag `5FC102` changed to `5FC107`: `chuid_tag_is_5fc102_and_not_the_layout_text_5fc107`,
  `every_row_of_tables_2_and_3_matches`, `from_tag_inverts_tag_for_every_object_and_rejects_others`,
  `tags_container_ids_and_oids_are_pairwise_unique`.
- CCC container `DB00` replaced by `3000` (a swapped row): `every_row_of_tables_2_and_3_matches`,
  `tags_container_ids_and_oids_are_pairwise_unique`.
- Certificates for `9C` and `9D` swapped in `KeyRef::certificate`:
  `certificate_objects_map_to_the_key_references_the_standard_names`, `certificate_objects_per_key`.
- Retired key reference `0x81+n` changed to `0x82+n`: `retired_slot_arithmetic_holds_at_both_ends_and_between`.
- Retired 20 container `0x1014` changed to `0x1013`: `retired_slot_arithmetic_holds_at_both_ends_and_between`,
  `every_row_of_tables_2_and_3_matches`.
- RSA 2048 added to the after-2030 asymmetric list: `table_10_permissions`; RSA 3072 replaced there:
  `card_authentication_key_is_not_barred_from_rsa_by_this_crate`, `table_10_permissions`.
- `63 00` classified as `RetriesLeft(0)`: `status_families_and_63_00_versus_63_c0`.
- CertInfo mask widened to accept bit 2: `cert_info_accepts_only_00_and_01`.
- `BLOCKED` added to PUT DATA's set: `per_command_sets_differ`.
- `7F61` wrapped in `53`: `only_7e_and_7f61_are_their_own_response_tag`.
- AID bytes, truncated AID, `DISCOVERY_AID_LEN`: `aid_rid_and_truncated_aid`, `select_headers`,
  `discovery_aid_element_is_4f_0b_and_the_aid`.
- Signature certificate made Mandatory: `object_table_has_36_entries_with_7_2_27_by_requirement`.
- SMCS OID `.23` changed to `.32`: `the_four_last_oids_read_from_their_rows_of_table_3`.
- `tag_list_lc` `2+len` changed to `3+len`: `tag_list_lc_is_5_for_three_byte_tags_3_for_7e_and_4_for_7f61`.
- `KeyRef::new` accepting `96` or `AA`: `key_references_and_auth_references_are_separate_spaces`,
  `every_defined_reference_has_b7_and_b6_clear`.
- `9B` added to the generatable set: `only_five_references_can_be_generated`.
- `05` mapped to RSA 2048: `algorithm_bytes_match_table_9_and_reserved_values_are_rejected`.
- P-256 point length 65 changed to 64: `point_lengths_and_modulus_lengths`,
  `generate_ec_response_point_tag_and_length`.
- RSA 2048 dropped from `takes_exponent`: `mechanism_ids`.
- `CLA_SM` `0C` changed to `0D`: `cla_values`, `other_header_bytes`.
- `6A 82` classified as Other: `every_table_7_row_has_its_own_kind`, `per_command_sets_differ`.
- `SM_NOT_SUPPORTED` `6882` changed to `6883`: `secure_messaging_status_set`.
- `INS_VERIFY` `20` changed to `21`: `ins_bytes`, `verify_header_for_the_application_pin`.
- PIN Usage Policy reserved-bit mask and the Global PIN bit: `pin_usage_policy_bits`.
- `PIN_PAD_BYTE` changed to `00`: `pin_is_padded_with_ff_to_eight_bytes`.
- `EMPTY_DATA_OBJECT` changed: `empty_object_is_53_00`.
- `DATA_P2` `FF` changed to `FE`; `VERIFY_LC_PIN` `08` changed to `06`: `get_data_headers`,
  `verify_header_for_the_application_pin`.
- `EXPONENTIATION` `85` changed to `81`; `CERT_INFO` `71` changed to `72`: `ecdh_on_9d_uses_p1_11_p2_9d_and_tag_85`,
  `certificate_object_tags_in_order`.
- `DATA_MODEL_NUMBER` changed: `data_model_numbers`.
- `CHUID` capacity 2881 changed to 2916: `every_capacity_of_table_8_matches`, `capacity_equals_the_element_sum_where_the_tables_agree`.
- EDC max changed from 0 to 1: `error_detection_code_is_last_and_empty`, `element_tables_9_to_15_match`.
- Fingerprints capacity 4006 changed to 4000: the same two tests.
- `keysWithOffCardCerts` max 1 changed to 124 (the glued reading): `capacity_equals_the_element_sum_where_the_tables_agree`,
  `element_tables_19_to_44_match`.
- Retired certificates 19 and 20 given the recommended note instead of unread: `element_tables_19_to_44_match`.
- MSCUID made mandatory in the retired certificate tables: `element_tables_19_to_44_match`.
- `RetryLimit` of `97` changed to Issuer Specific; `Unblocks` Platform Specific moved off `00`:
  `auth_reference_retry_and_unblock_cells`.
- VERIFY contactless changed from SM or VCI to VCI: `contactless_availability_of_table_2`.
- PUK contactless made VCI; `9B` contactless made Always; Fingerprints contact access made Always:
  `auth_reference_kinds_and_conditions`, `key_security_conditions`, `every_row_of_tables_2_and_3_matches`.
- Part 3 (`tests/client.rs`): `pivCrypt` given the return codes of `pivGetData`: `every_code_is_listed_somewhere_and_ok_is_first`,
  `return_code_lists_of_every_entry_point`.
- `PIV_SM_FAILED` added to `pivPutData`: `return_code_lists_of_every_entry_point`.
- Connection element `Local` `90` changed to `80`; the `8x` test changed to `9x`: `table_2_connection_description_tags`,
  `worked_connection_descriptions_of_section_3_1_2`.
- `pivGenerateKeyPair` moved into the cryptographic group: `table_1_entry_points_and_groups`.
- Entry point name `pivLogIntoCardApplication` misspelt: `table_1_entry_points_and_groups`.
- `contact_only` without `pivGenerateKeyPair`; the `pivCrypt` key `04` rule moved to `9D`; empty-object code `Ok`;
  minimum buffer 1024; authenticator template tag `61`: `stated_rules_of_the_client_api` (the last:
  `table_3_authenticator_template_tags`).
- 2026-12 round, `src/secure_messaging.rs`: `Cs7` nonce 24 changed to 16: `table_18_cipher_suites`; `Cs2` KDF bits 512 changed to
  256: `table_18_cipher_suites`, `constructed_four_session_keys_fill_the_kdf_output`; `Cs7` hash changed to SHA-256:
  `table_18_cipher_suites`; `TAG_MAC` `8E` changed to `8F`: `table_21_secure_messaging_tags`; Intermediate role `12` changed to
  `11`, and `7F49`/`5F20` swapped in `CVC_TAGS`: `tables_19_and_20_certificate_formats`; `MAC_TLV_LEN` 10 changed to 9 and
  `RESPONSE_COUNTER_MSB` `80` changed to `40`: `framing_constants_of_section_4_2`.
- 2026-12 round, Table 1: `pairing_code_required` with its `!` removed: `table_1_every_row_and_every_check_mark`; `5C` in the
  value list changed to `5D`: `table_1_every_row_and_every_check_mark` and the unit test `every_table_1_value_is_accepted`.
- 2026-12 round: `has_retry_counter` made `true` for `98`: `pairing_code_has_no_retry_counter_while_table_4_prints_issuer_specific`;
  `pivPutData` list with `CARD_READER_ERROR` and `INSUFFICIENT_CARD_RESOURCE` swapped: `return_code_lists_of_every_entry_point`;
  `pivConnect` list reversed at its ends (`Ok` moved last): `return_code_lists_of_every_entry_point`,
  `every_code_is_listed_somewhere_and_ok_is_first`; 3DES `key_bits` 192 changed to 168: `families_key_bits_and_deprecation`.
- 2026-12 round, the three templates (`src/tlv.rs`, `apt.rs`, `authenticate.rs`, `public_key.rs`), each caught by
  `tests/templates.rs`, some also by the damaged-template sweep: a second tag byte with b8 set, `FF` as a tag, `80`
  as a length, an unchecked value split, trailing bytes and duplicates accepted; `0x7F` written or counted as a long
  length (survived at first: `constructed_length_forms_change_at_128_and_256_bytes` was added for it), 256 written
  with `81`; the buffer check off by one; the 65535 limit raised; `79` optional; `50` written as `5F50`; an unlisted
  object refused; `06` unchecked; `AC` without `80` accepted; only one algorithm listed; an empty `4F` accepted; an
  unknown `7C` object skipped; `85` read as `81`; the builder order changed; the modulus length, point prefix, point
  length or empty exponent unchecked; `86` accepted for RSA.
- 2026-12, review of that round, each caught by `tests/templates.rs`: leading or trailing padding refused, `FF` not
  padding, padding accepted inside a template; `1E` or `80` accepted as a second tag byte, no third tag byte, a fourth
  one; `83` or `84` refused, only two length bytes counted; an empty `aid` or `authority_aid` written; a second `AC`
  accepted; the key establishment order replaced by that of `write` and the reverse; `85` before `81` without a
  witness; an RSA 3072 modulus longer than 384 bytes accepted; the P-384 point prefix unchecked.

- Round 10, the `AC` template (`src/control_reference.rs`), each run with `cargo test -p piv-model -p piv-applet
  --no-fail-fast`: M580 template tag `AD`; M581 an unlisted object skipped; M582 a second `80` accepted; M583 a second
  `81` accepted; M584 a longer `80` accepted; M585 an empty `81` accepted; M586 `81` accepted with ECC; M587 the builder
  writing a parameter for ECC; M588 the builder writing an empty parameter; M589 the last parameter byte not written;
  M590 always `11` written; M591 the parsed parameter dropped; M596 `83` for `80`. M581 to M586 fail
  `constructed_control_references_that_are_refused`, M587 and M588
  `control_references_that_would_not_be_read_back_are_not_written`, the others
  `constructed_control_references_of_every_mechanism` or the applet's
  `keys::tests::a_host_using_piv_model_generates_every_mechanism`.

- Round 14, each run with `cargo test -p piv-model --test templates`: the exponent's bounds `3..=32` moved by one
  at either end, the odd test dropped, leading `00` not skipped:
  `constructed_rsa_exponents_at_the_edges_of_the_range`; two different suites accepted, a repeated one refused, the
  suite found not returned: `constructed_secure_messaging_suite_of_the_property_template`.

Not mutation-proven, and so not marked `[ok]` above: `KeyRef::kind`, the `names_are_distinct_and_non_empty` test and
the `[unread]` rows' derived values.

## Robustness under damaged and hostile input

Seeded pseudo-random sweeps. Each row failed when the code it covers was deliberately broken.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | Arbitrary bytes given as an object tag, a `CertInfo` value or a PIN are refused or come back as they went in | SP 800-73-5 Part 1 Appendix A; Part 2 §2.4.3 | `crates/piv-model/tests/robust.rs::arbitrary_bytes_are_refused_or_come_back_as_they_went_in` |
| [ok] | Truncated and damaged property, authentication, control reference and public key templates are refused, or what is written from the reading reads the same; no panic | P2 §3.1.1, §3.2.4, §3.3.2 | `crates/piv-model/tests/robust.rs::damaged_templates_are_refused_or_read_as_what_they_write` |
