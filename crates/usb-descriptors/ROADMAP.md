# usb-descriptors roadmap

Statuses: `[ok]` the named test exists, passes, and failed when the code it guards was broken
(each row names the break); `[unread]` the test passes but the anchor could not be read from
the source, or the rule is a heuristic; `[open]` not done. Test names are in `tests/standard.rs`
(S), `tests/ccid.rs` (C) or the unit tests beside the code (U). Section numbers in the Anchor
column are those of the standards; `design` means `docs/design/usb-descriptors.md`.

## Framing

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | Multi-byte fields are little-endian | USB 2.0 §8.1; CCID 1.1 §1.3 | S `device_fields_are_read_at_the_right_offsets_little_endian` (broke: `u16_at` big-endian; 36 tests failed) |
| [ok] | Next descriptor is located by `bLength`, not by the defined size | USB 2.0 §9.5 | S `n_ccid_long_surplus_is_ignored_but_b_length_still_locates_the_next` (broke: advance by `min(bLength, 54)`) |
| [ok] | `bLength` below 2 is an error so the walker cannot loop | design §0 (crate rule, not quoted) | S `n_one_b_length_cannot_carry_a_type_byte`, `n_zero_b_length_ends_the_walk_with_an_error` (broke: guard `< 1`; the first failed) |
| [ok] | `bLength` smaller than defined is rejected by every typed view | USB 2.0 §9.5 | S `n_ccid_short_is_rejected_by_the_typed_parser`, `n_ep_short_is_a_typed_error_and_the_walk_continues_by_b_length` (broke: accept `MIN_LEN / 2`) |
| [ok] | `bLength` larger than defined is tolerated, surplus ignored | USB 2.0 §9.5 | S `surplus_b_length_is_tolerated_by_typed_parsers` (broke: require `== MIN_LEN`) |
| [ok] | Input shorter than `bLength` is `Truncated`, never read past | USB 2.0 §9.5 | S `n_trunc_header_promises_more_than_the_input` (broke: removed the length check; it panicked) |
| [ok] | A typed view checks the type byte | USB 2.0 §9.5 | S `n_type_wrong_typed_parser` (broke: check disabled) |
| [ok] | Unknown descriptor types are skipped by `bLength`, not an error | USB 2.0 §9.5 | S `n_unknown_type_is_skipped_by_b_length` (broke: unknown type yields `Err`) |
| [ok] | The walkers never panic or loop on truncated or corrupted input | design §4 (rules) | S `no_input_truncated_or_corrupted_makes_the_walkers_panic_or_loop` (broke: `bLength < 1` guard; it failed) |

## Configuration

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | `wTotalLength` counts the configuration's own bytes; below that is `BelowHeader` | USB 2.0 §9.6.3 Table 9-10 | S `n_total_tiny_is_below_the_header`, `blob_walks_as_six_raw_descriptors_summing_to_w_total_length` (broke: check `< 5`; body cut by 9) |
| [ok] | `wTotalLength` beyond the input is `ExceedsInput` | USB 2.0 §9.6.3 | S `n_trunc_header_promises_more_than_the_input` (broke: check loosened by 100) |
| [ok] | A descriptor crossing `wTotalLength` is `EndsInsideDescriptor` | USB 2.0 §9.6.3 | S `n_total_low_cuts_a_descriptor_in_half` (broke: reported as another reason) |
| [ok] | Bytes after `wTotalLength` are exposed, not parsed or refused | USB 2.0 §9.4.3 | S `n_trailing_bytes_are_exposed_not_parsed` (broke: require `== input length`) |
| [ok] | Class descriptors belong to the interface they follow; endpoints are separated from them | USB 2.0 §9.4.3, §9.5 | S `blob_groups_into_one_interface_view` (broke: `class_specific` selects endpoints) |
| [ok] | `bNumEndpoints` disagreeing with the endpoints found is an `Issue`, not an error | USB 2.0 §9.6.5 | S `n_numep_mismatch_is_an_issue_not_an_error` (broke: comparison `<`) |
| [ok] | Other_Speed_Configuration is the same layout, type 7 | USB 2.0 §9.6.4 Table 9-11 | S `other_speed_configuration_uses_the_same_parser` (broke: `is_other_speed` tests type 2) |
| [ok] | Configuration fields, `bMaxPower` in 2 mA units, `bmAttributes` D5/D6/D7 | USB 2.0 §9.6.3 | S `configuration_header_reads_length_attributes_and_power`, `sentinel_values_expose_a_field_read_from_a_neighbouring_offset`, `configuration_issue_when_bit_7_is_clear` (broke: unit x1; D5 and D6 bit positions; `iConfiguration` offset; D7 issue suppressed) |

## Standard descriptors

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | Device descriptor offsets (18 bytes) | USB 2.0 §9.6.1 Table 9-8 | S `device_fields_are_read_at_the_right_offsets_little_endian`, `sentinel_values_expose_a_field_read_from_a_neighbouring_offset` (broke: `idVendor`, `iSerialNumber`, `bDeviceProtocol` offsets) |
| [ok] | Device soft checks: `bMaxPacketSize0` in {8,16,32,64}; sub-class 0 when class 0 | USB 2.0 §9.6.1 | S `device_issues_report_soft_problems_without_refusing_to_parse`, `device_issues_stay_quiet_for_legal_values` (broke: drop 64; sub-class rule ignoring class) |
| [ok] | Device_Qualifier offsets (10 bytes) and `bReserved` zero | USB 2.0 §9.6.2 Table 9-9 | S `qualifier_distinguishes_packet_size_from_configuration_count`, `qualifier_reserved_byte_is_an_issue` (broke: `bNumConfigurations` offset; issue threshold) |
| [ok] | Interface descriptor offsets (9 bytes) | USB 2.0 §9.6.5 Table 9-12 | S `interface_fields`, `sentinel_values_expose_a_field_read_from_a_neighbouring_offset` (broke: class, sub-class, `iInterface` offsets) |
| [ok] | Alternate settings: one view per (interface, alt setting) with its own endpoints | USB 2.0 §9.6.5 | S `alternate_settings_each_get_a_view_with_their_own_endpoints` (broke: a run no longer ends at the next interface descriptor) |
| [ok] | Endpoint offsets, number, direction, transfer type | USB 2.0 §9.6.6 Table 9-13 | S `endpoint_fields_for_the_three_ccid_endpoints`; U `endpoint::tests::*` (broke: number mask, direction bit, transfer-type mask) |
| [ok] | `wMaxPacketSize` bits 10..0, additional transactions bits 12..11 | USB 2.0 §9.6.6 | U `max_packet_size_and_additional_transactions_split_the_word`; S `endpoint_decodes_additional_transactions_and_flags_reserved_bits` (broke: mask 0x0FFF; shift 12) |
| [ok] | Reserved bits of address, attributes and `wMaxPacketSize` reported by `reserved_bits_clean` | USB 2.0 §9.6.6 | U `reserved_address_bits_neither_count_as_number_nor_pass_the_clean_check` (broke: address mask 0x30) |
| [ok] | String descriptor 0 is a LANGID array; others are UTF-16LE without NUL, lossy | USB 2.0 §9.6.7 Tables 9-15, 9-16 | S `string_descriptor_zero_is_a_langid_array`, `string_descriptor_decodes_utf16le_without_terminator` (broke: unit width; U+FFFD replaced) |
| [ok] | Odd string payload is `BadLength` | crate rule (design §2.8), not quoted | S `n_str_odd_payload_is_rejected` (broke: modulus 3) |
| [unread] | Interface Association descriptor layout, type 11, 8 bytes | USB 3.2 §9.6.4 Table 9-24, §9.4 Table 9-6. Not in USB 2.0 and not in the IAD ECN text; offsets 2-7 were compared with `pdftotext -raw` of the USB 3.2 PDF, the 8-byte length is derived | S `interface_association_fields_and_range`, `n_iad_is_attached_to_the_interfaces_it_covers`, `an_iad_covers_only_its_own_range` (broke: type code 12; `bFirstInterface` and `bFunctionSubClass` offsets; range bounds) |

## CCID class descriptor

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | 54-byte layout; every offset of Table 5.1-1 (re-derived from the PDF raw text, sums to 54) | CCID 1.1 §5.1 Table 5.1-1 | C `short_apdu_descriptor_fields_sit_at_the_offsets_of_table_5_1_1`, `every_field_reads_its_own_bytes_in_a_sentinel_descriptor` (broke: `dwFeatures`, `dwMaxCCIDMessageLength`, `dwMaxIFSD`, `dwDefaultClock`, `dwDataRate`, `dwSynchProtocols`, `dwMechanical`, `bMaxSlotIndex`, `bNumDataRatesSupported`, `bClassGetResponse`, `bPINSupport` offsets) |
| [ok] | `bLength < 54` rejected; `bLength > 54` tolerated | CCID 1.1 §5.1; USB 2.0 §9.5 | S `n_ccid_short_is_rejected_by_the_typed_parser`, `n_ccid_long_surplus_is_ignored_but_b_length_still_locates_the_next`; U `a_short_descriptor_is_refused_before_any_field_is_read` |
| [ok] | `wLcdLayout` is XX lines then YY characters (high byte first) | CCID 1.1 §5.1 | C `pinpad_descriptor_decodes_lcd_as_lines_then_characters` (broke: byte order swapped) |
| [ok] | Exchange level from the three level bits; none means character | CCID 1.1 §5.1 | C `short_apdu_features_decode_to_short_apdu_level_with_wakeup`, `exchange_level_is_character_when_no_level_bit_is_set_and_invalid_for_several` (broke: short APDU decoded as TPDU) |
| [ok] | Bits not in the table (0x01, 0x0800, 0x00200000 up) are `unknown_bits`, never errors | CCID 1.1 §5.1; design §3.4, A6 | C `iccd_descriptor_uses_bit_0x0800_which_is_unknown_not_invalid`; U `features_known_mask_leaves_the_undefined_bits_visible` (broke: 0x0800 added to the known mask) |
| [ok] | `parse` does not judge values; `validate` does | design §3.5 | C `feature_rules`, `field_range_rules` call `CcidDescriptor::from_bytes(..).unwrap()` on descriptors that violate the rules |
| [ok] | At most one exchange-level bit | CCID 1.1 §5.1 | C `feature_rules` (broke: threshold 2) |
| [ok] | Not both 0x40 and 0x80 | CCID 1.1 §5.1 | C `feature_rules` (broke: `&&` to `||`; six tests failed) |
| [ok] | APDU level needs 0x02 and (0x40 or 0x80); TPDU level does not | CCID 1.1 §5.1 | C `feature_rules`, `tpdu_level_without_0x02_is_valid` (broke: 0x02 requirement dropped) |
| [ok] | 0x00100000 needs configuration D5 | CCID 1.1 §5.1 | C `wakeup_bit_with_remote_wakeup_clear_yields_exactly_one_violation`, `the_reference_blob_validates_clean_with_full_context` (broke: condition inverted) |
| [ok] | Extended level: `dwMaxCCIDMessageLength` in 261+10 .. 65544+10; otherwise not below Bulk-OUT `wMaxPacketSize` | CCID 1.1 §5.1 | C `message_length_rules_depend_on_the_exchange_level` (broke: lower bound 270; upper bound 65555; comparison against half the packet size) |
| [ok] | `dwProtocols` reserved bits, `bVoltageSupport` above 04h, `dwSynchProtocols` non-zero, `bPINSupport` above 03h, `bMaxCCIDBusySlots` zero | CCID 1.1 §5.1 and footnote 1 | C `field_range_rules` (broke: each of the five thresholds) |
| [ok] | `bNumEndpoints` 2 or 3; Bulk-IN and Bulk-OUT present; Interrupt-IN number differs from Bulk-IN | CCID 1.1 §4.3, §5.2, §5.2.3 | C `endpoint_rules` (broke: allow 4; remove each missing-endpoint check; invert number comparison) |
| [ok] | Class descriptor placement among the endpoints is not fixed; accept it anywhere in the interface's run | design A2; USB 2.0 §9.5 | S `ccid_class_descriptor_placed_after_the_endpoints_is_still_found` (broke: class-specific scan stops at the first endpoint) |

## Class scoping and classification

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | Type 0x21 is the CCID descriptor only inside a class 0Bh interface | CCID 1.1 §5.1; HID 1.11 (same value) | S `n_hid_class_keeps_type_0x21_out_of_the_ccid_parser` (broke: scoping removed) |
| [unread] | The scoping of class descriptor types by interface class is inferred, not stated (A4) | design A4; USB 2.0 §9.5, §9.7.1 | same test as above; the code does what the inference says |
| [ok] | Protocol 01h is ICCD version A, 02h version B, other non-zero is reserved | ICCD 1.0 §4.3; CCID 1.1 §4.3 | C `control_protocols_and_other_combinations` (broke: A and B swapped) |
| [ok] | Not class 0Bh/00h is not a smart card interface | CCID 1.1 §4.3 | C `control_protocols_and_other_combinations` (broke: class check inverted; sub-class check removed) |
| [ok] | CCID is the verdict for protocol 00h with two or three endpoints unless the fingerprint matches | CCID 1.1 §4.3 | C `reference_blob_classifies_as_ccid`, `one_value_off_the_fingerprint_is_ccid` (broke: busy-slot condition dropped) |
| [unread] | ICCD bulk fingerprint (`bMaxSlotIndex` 0, voltage 01h, low word 0840h, busy slots 1) is a heuristic | ICCD 1.0 §5.1 fixes the values (read from the PDF raw text); neither document states a rule for telling bulk ICCD from CCID | C `iccd_fingerprint_on_a_bulk_interface_is_a_heuristic_iccd_verdict`; the verdict is `Confidence::Heuristic` |
| [unread] | A7: protocol 00h with fewer than two endpoints is `Unknown` | design A7; ICCD 1.0 §4.3, §5.2; CCID 1.1 §4.3 (no single sentence states it) | C `control_protocols_and_other_combinations` (broke: threshold `< 1`) |
| [ok] | A5: CCID and ICCD disagree on the APDU-level rule, so validate by profile after classifying | design A5; CCID 1.1 §5.1; ICCD 1.0 §5.1 | C `iccd_descriptor_is_judged_by_its_own_profile` (broke: profile ignored) |
| [unread] | Protocol 00h with no readable class descriptor is a heuristic `Ccid` | crate choice, no source | C `bulk_protocol_without_a_class_descriptor_is_a_heuristic_ccid` |

## Ambiguities of design section 7

| Status | Ambiguity | What the code does | Row or test |
|---|---|---|---|
| [unread] | A1: IAD source is USB 3.2, not USB 2.0 | Parses it as in USB 3.2 Table 9-24; walks past it; attaches it to the interfaces in its range | IAD row above |
| [ok] | A2: CCID descriptor placement and endpoint order unspecified | Found anywhere in the run; endpoints identified by direction and type, never position | placement row above; C `endpoint_rules` |
| [unread] | A3: fixed `bLength` of device 18, qualifier 10, configuration 9, IAD 8 are sums of the tables, not literals | Uses those sums as minimums; only interface 9, endpoint 7 and ICCD's 12h are literals in the sources | S `device_fields_are_read_at_the_right_offsets_little_endian` and the sentinel test |
| [unread] | A4: scoping of class descriptor types is inferred | Interpreted by the enclosing interface's class | scoping rows above |
| [ok] | A5: CCID versus ICCD APDU rule | `Profile::Iccd` skips the APDU, message-length and endpoint rules | A5 row above |
| [ok] | A6: `dwFeatures` 0x0800 and 0x00000001 undefined in CCID 1.1 | Reported by `unknown_bits`, never a violation | A6 row above |
| [unread] | A7: ICCD protocol 00h with 0 or 1 endpoints | `Unknown` | A7 row above |
| [unread] | A8: bulk `wMaxPacketSize` legal values (USB 2.0 chapter 5 not read) | Never a parse error or violation; CCID's 8/16/32/64/512 list is not enforced | S `unusual_bulk_packet_sizes_are_not_a_parse_error` |
| [open] | A9: USB 2.0 ECNs and CCID/ICCD errata were not checked | Nothing | none |

## Not built

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | Builders: `Encode`, `ConfigurationBuilder` | design §4 | none |
| [ok] | `EndpointDescriptor::interval_rule(Speed)` gives `bInterval` as a period in frames or microframes (isochronous 1 to 16 as `2^(n-1)`, interrupt 1 to 255 below high speed and 1 to 16 as `2^(n-1)` at it) or a maximum NAK rate (high-speed bulk OUT and control), and `None` outside those ranges and for the combinations the table does not define. The design called it `interval(speed)`; that name is the raw accessor | USB 2.0 §9.6.6 Table 9-13 | endpoint::tests::isochronous_interval_is_a_power_of_two_from_one_to_sixteen; endpoint::tests::interrupt_interval_is_linear_below_high_speed_and_exponential_at_it; endpoint::tests::high_speed_bulk_out_and_control_carry_a_nak_rate_and_nothing_else_does (mutated: shift by `b`, and the bulk-OUT guard removed) |
| [ok] | ICCD-specific checks (`IccdViolation`; the caller chooses them after `classify`): `bAlternateSetting` 0, bulk `wMaxPacketSize` in {8,16,32,64}, bulk `bInterval` 0, device class 0/0/0, every fixed class descriptor value of Table 5.1-1 (`dwMaxIFSD` FEh only for T=1), T=0 with character level and T=1 with an APDU level, `dwMaxCCIDMessageLength` by transfer mode. Checks added after this row: see the two rows below | ICCD 1.0 §4.1, §4.3, §5.1, §5.2 | C `the_iccd_reference_descriptor_has_no_findings_in_either_transfer_mode`, `each_fixed_class_descriptor_value_is_checked_at_its_own_offset`, `max_ifsd_is_fixed_only_for_t1_and_the_protocol_level_pairs_are_the_supported_ones`, `message_length_range_depends_on_the_transfer_mode`, `the_iccd_device_descriptor_is_class_zero_sub_class_zero_protocol_zero`, `iccd_interface_rules_for_alternate_setting_and_bulk_endpoints`, `iccd_interface_rules_include_the_class_descriptor_and_skip_other_classes` (broke: `dwDataRate` and `bPINSupport` offsets; `bVoltageSupport` and `bMaxCCIDBusySlots` values; message-length upper bound and bulk header; `dwMaxIFSD` tied to T=0; level 3 admitted; packet size 512 admitted; interval and alternate-setting thresholds; class scoping; device check dropping the protocol byte; range applied to a reserved protocol) |
| [unread] | ICCD `bNumEndpoints` by `bInterfaceProtocol` (`IccdViolation::EndpointCount`): protocol 00h takes 2 or 3, 01h takes 0, 02h takes 0 or 1; a reserved protocol and a non-0Bh class are not judged. The values of Table 4.3-1 are legible but the PDF text of that table interleaves its columns, so the pairing of count to protocol is read from the cell texts ("bulk transfers optional interrupt-IN", "Control transfers (no interrupt-IN)", "optional interrupt-IN", and the 00h-03h endpoint list), not from row alignment. Not read from the PDF raw text | ICCD 1.0 §4.3 Table 4.3-1 | C `iccd_endpoint_count_depends_on_the_protocol` (broke: protocol 00h admits 4; protocol 01h admits 1; protocol 02h admits 2) |
| [ok] | ICCD Interrupt-IN `bInterval` of zero is a finding (`IccdViolation::InterruptIntervalZero`); 1 to 255 ms is legal. Only IN interrupt endpoints, and CCID's high-speed exponent rule (CCID 1.1 §5.2.3, 1 to 16) is not applied, since ICCD states milliseconds only | ICCD 1.0 §5.2.3 Table 5.2-4 | C `iccd_interrupt_in_interval_must_be_nonzero` (broke: zero test became `== 1`; direction test removed) |
| [ok] | IAD checks: `bFunctionClass` non-zero (`InterfaceAssociation::issues`); every number in the range present, so the set is contiguous, and the IAD ahead of the interfaces it covers (`Configuration::association_issues`) | USB 3.2 §9.6.4 | S `iad_function_class_zero_is_an_issue`, `a_well_formed_association_has_no_issues`, `an_association_whose_interfaces_are_not_all_present_is_reported_per_number`, `an_association_after_an_interface_it_covers_is_reported`, `association_issues_combine_class_and_each_association_in_order` (broke: class test `== 1`; before/after comparison inverted, 4 failed; missing-number arm returns none; range end one short) |
| [ok] | Device_Qualifier `bcdUSB` at least 0200h; `bcdUSB` of a device or qualifier is BCD (every nibble 0-9); no floor on a device's `bcdUSB`, since a full-speed device may report 1.1 | USB 2.0 §9.6.1, §9.6.2 | S `device_bcd_usb_is_checked_for_decimal_digits_and_not_for_a_floor`, `qualifier_bcd_usb_must_be_at_least_0200`, `qualifier_distinguishes_packet_size_from_configuration_count` (broke: floor `<=`; nibble limit 10; qualifier BCD check dropped) |
| [open] | Descriptors between the configuration header and the first interface or IAD ("global" to every function) have no accessor of their own; they appear in `descriptors()` as `Other` | design §5.2; IAD ECN | none |
| [ok] | The crate builds and its tests pass on Rust 1.85.0 (the declared MSRV); it avoids let chains (1.88) | `docs/msrv.md` | `cargo +1.85.0 test -p usb-descriptors` passes (run by hand on 2026-11-13; the `msrv` job of GitHub Actions run 43543617695 on `main`, 2026-11-14, ran `cargo test` on 1.85 for the workspace and concluded success) |
