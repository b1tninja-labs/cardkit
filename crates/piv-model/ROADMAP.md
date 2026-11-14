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
| [unread] | 3-key Triple DES is 192 bits and a P-384 coordinate is 48 bytes: both are derived (the 3DES row prints no size; the 97-byte point fixes 48), not printed | SP 800-78-5 Table 9; P2 Table 13 | `algorithms::families_key_bits_and_deprecation`, `algorithms::point_lengths_and_modulus_lengths` |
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
| [unread] | The twelve first-byte values of Table 1 are checked; the check marks that say what each value means are not recoverable from the text | P1 §3.3.2 Table 1 | `wire::pin_usage_policy_bits` (`first_byte_in_table_1`) |
| [ok] | PIN is 6 to 8 ASCII digits, padded with `FF` to 8 bytes | P2 §2.4.3 | `wire::pin_is_padded_with_ff_to_eight_bytes` |
| [ok] | Data model number `0x10`, version `0x01` | P1 §3.1.1; App. A | `wire::data_model_numbers` |
| [ok] | GENERATE response: tag `86` L 65 or 97; tags `7F49`, `81`, `82`, `AC` | P2 §3.3.2 Tables 11 to 13 | `wire::generate_ec_response_point_tag_and_length` |
| [ok] | ECDH on `9D`: P1 `11`, P2 `9D`, point in tag `85`, 32-byte shared secret | P2 App. A.5.2.1.1 | `wire::ecdh_on_9d_uses_p1_11_p2_9d_and_tag_85` |
| [open] | Retry counter and number-of-unblocks columns of Table 4 | P1 Table 4 (cells ambiguous in both extractions) | none |
| [open] | Container minimum capacities and "Max. Bytes" columns | P1 Table 8, Tables 9 to 44 (footnote digits glued to numbers) | none |
| [open] | Which commands are available on the contactless interface | P2 Table 2 | none |
| [open] | Secure messaging protocol, cipher suites, CVC format | P2 §4 | none (out of scope) |
| [open] | Part 3 client API names and return codes | SP 800-73-5 Part 3 (not read) | none |
| [ok] | Build and test on the 1.85 toolchain | `docs/msrv.md` | `cargo +1.85.0 test -p piv-model` passes (run by hand on 2026-11-13; the `msrv` job of GitHub Actions run 43543617695 on `main`, 2026-11-14, ran `cargo test` on 1.85 for the workspace and concluded success) |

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
- PUK contactless made VCI; `9B` contactless made Always; Fingerprints contact access made Always:
  `auth_reference_kinds_and_conditions`, `key_security_conditions`, `every_row_of_tables_2_and_3_matches`.

Not mutation-proven, and so not marked `[ok]` above: `KeyRef::kind`, the `names_are_distinct_and_non_empty` test and
the `[unread]` rows' derived values.
