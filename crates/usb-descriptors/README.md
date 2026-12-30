# usb-descriptors

Zero-copy parser for USB standard descriptors and the Smart Card Device Class descriptor of
CCID 1.1 (also used by ICCD 1.0). `#![no_std]`, no allocation, no dependencies, no I/O.
It is built from `docs/design/usb-descriptors.md`; `ROADMAP.md` lists every obligation with
its anchor and test.

## Layers

| Layer | Items |
|---|---|
| Raw | `RawDescriptors` walks a blob by `bLength`; `RawDescriptor` is one framed descriptor |
| Typed views | `DeviceDescriptor`, `DeviceQualifier`, `ConfigurationHeader`, `InterfaceAssociation`, `InterfaceDescriptor`, `EndpointDescriptor`, `StringDescriptor`, `CcidDescriptor` |
| Configuration | `Configuration::parse`, then `raw_descriptors()`, `global_descriptors()`, `descriptors()` or `interfaces()` (`InterfaceView`) |
| Builders | `Encode` (`DeviceFields`, `QualifierFields`, `ConfigurationFields`, `InterfaceFields`, `EndpointFields`, `AssociationFields`, `CcidFields`), `ConfigurationBuilder`, `encode_string`, `encode_lang_ids` |
| CCID | `Features`, `VoltageSupport`, `Protocols`, `SynchProtocols`, `Mechanical`, `PinSupport`, `LcdLayout`, `CcidDescriptor::validate`, `CcidViolation` |
| Classification | `classify` returns `Classification { kind, confidence, reasons }` |

```rust
use usb_descriptors::{Configuration, SmartCardKind, classify};

fn first_reader(blob: &[u8]) -> Option<u32> {
    let config = Configuration::parse(blob).ok()?;
    for view in config.interfaces().flatten() {
        let Some(card) = classify(&view) else { continue };
        if card.kind == SmartCardKind::Ccid {
            return Some(view.smart_card()?.ok()?.max_message_length());
        }
    }
    None
}
```

## Rules the code follows

- Multi-byte fields are little-endian (USB 2.0 section 8.1).
- The next descriptor is located by `bLength`. A `bLength` below 2 is an error (it could not
  advance), below the defined size is an error, above it is tolerated and the surplus ignored.
- `wTotalLength` counts the configuration descriptor's own bytes. Bytes after it are exposed
  through `Configuration::trailing`, never parsed.
- Bit 7 of `bDescriptorType` is ignored on input (Common Class 1.0 section 3.11).
- Descriptor type 0x21 is a `CcidDescriptor` only inside an interface of class 0Bh; anywhere
  else it is `Descriptor::Other` (HID uses the same value).
- `CcidDescriptor::parse` never judges values. `validate` reports the `dwFeatures` rules and
  the others as `CcidViolation`s, and needs `Profile::Iccd` for ICCD descriptors because the
  two documents disagree on the APDU-level rule. Choose the profile with `classify` first.
- Soft problems are `Issue`s, never parse errors.
- The iterators are total: they never panic, never read past the slice, and end after the
  first framing error. A typed error (a short interface or endpoint) is yielded and the walk
  continues, because `bLength` still locates the next descriptor.

## Deviations from the design document

1. The builders write into a caller's slice, and by default nothing allocates. There is an
   `alloc` feature, off by default and with no dependency (it only declares `extern crate
   alloc`), which adds `ConfigurationBuilder::build_vec(header, |b| ...)` returning a `Vec`;
   the design's `build(self)` is not that shape because the builder borrows a caller's slice.
   Default behaviour and the default API are unchanged, and the gates run without the feature
   as before; its tests (`tests/alloc.rs`) run with `cargo test -p usb-descriptors --features
   alloc`. There is no `std` feature: `Error` implements `core::error::Error`. The string
   descriptor encoders `encode_string` and `encode_lang_ids` are built (USB 2.0 §9.6.7) and
   refuse more than `MAX_STRING_UNITS` (126) units.
2. `Kind::Header` was added for framing errors, where the descriptor kind is not known.
3. `Classification` carries `confidence: Confidence` (`Certain` or `Heuristic`), as section 3.6
   says, not the `certain: bool` of the section 4 sketch.
4. `Configuration::raw_descriptors()` includes the configuration descriptor itself (six items
   for the 93-byte blob); `descriptors()` starts after it (five items).
5. `Configuration::parse` reports a `wTotalLength` larger than the input as
   `BadTotalLength { reason: ExceedsInput }`; the design allowed `Truncated` or this.
6. `CcidContext` gained `interface` and `profile`, and `endpoints` is an `Option`, so a caller
   without endpoints skips those rules instead of getting `MissingBulkIn`.
7. `StringDescriptor::lang_ids` returns an iterator, not an `Option`; the caller says which
   index it asked for. The odd-payload `BadLength` carries `min: 2`.
8. `DeviceDescriptor::issues`, `InterfaceView::issues` and the other `issues`/`validate`
   methods return `impl Iterator + use<>` over a fixed array, so they allocate nothing and
   do not borrow the descriptor.
9. `InterfaceView::endpoints()` yields `Result<EndpointDescriptor, Error>` so a short endpoint
   is visible; `class_specific()` yields `RawDescriptor`. Both are named iterator types.
10. Every typed view has `parse(RawDescriptor)`, `from_bytes(&[u8])`, `as_bytes()` and
    `MIN_LEN`; the type is checked before the length.
11. The `interval(speed)` helper of section 2.7 was not built.
12. `#![forbid(unsafe_code)]` is not repeated in `lib.rs`: the workspace lint table forbids it
    and `docs/layout.md` keeps lints out of source files.
13. No `let` chains are used, because they need Rust 1.88 and the MSRV is 1.85.

## Mutations recorded

Each was applied once, the named test failed, and the change was reverted. Numbers 1 to 5 are
the ICCD checks recorded first; 6 onwards were made on 2026-12-15 against the final tests
(the first failing tests are named, and the count is of all that failed).

| # | File | Mutation | Failing test |
|---|---|---|---|
| 1 | `src/iccd.rs` | ICCD endpoint count, protocol 00h: accept 4 | `iccd_endpoint_count_depends_on_the_protocol` |
| 2 | `src/iccd.rs` | ICCD endpoint count, protocol 01h: `== 0` to `<= 1` | same |
| 3 | `src/iccd.rs` | ICCD endpoint count, protocol 02h: `<= 1` to `<= 2` | same |
| 4 | `src/iccd.rs` | ICCD Interrupt-IN interval: zero test became `== 1` | `iccd_interrupt_in_interval_must_be_nonzero` |
| 5 | `src/iccd.rs` | ICCD Interrupt-IN interval: direction test removed | same |
| 6 | `src/iface.rs` | IAD bFunctionProtocol offset 6->5 | `encoded_interface_association_and_endpoint_fields_read_back_each_at_its_own_offset`, `sentinel_values_expose_a_field_read_from_a_neighbouring_offset` |
| 7 | `src/device.rs` | Device MIN 18->17 | `each_typed_view_refuses_one_byte_less_than_the_sum_of_its_table` |
| 8 | `src/device.rs` | Qualifier MIN 10->9 | `each_typed_view_refuses_one_byte_less_than_the_sum_of_its_table` |
| 9 | `src/config.rs` | Config MIN 9->8 | `each_typed_view_refuses_one_byte_less_than_the_sum_of_its_table` |
| 10 | `src/iface.rs` | Interface MIN 9->8 | `each_typed_view_refuses_one_byte_less_than_the_sum_of_its_table` |
| 11 | `src/endpoint.rs` | Endpoint MIN 7->6 | `each_typed_view_refuses_one_byte_less_than_the_sum_of_its_table`, `n_ep_short_is_a_typed_error_and_the_walk_continues_by_b_length` |
| 12 | `src/iface.rs` | IAD MIN 8->7 | `each_typed_view_refuses_one_byte_less_than_the_sum_of_its_table` |
| 13 | `src/ccid.rs` | CCID MIN 54->53 | `ccid::tests::a_short_descriptor_is_refused_before_any_field_is_read`, `each_typed_view_refuses_one_byte_less_than_the_sum_of_its_table` and 1 more |
| 14 | `src/classify.rs` | A7 threshold <2 -> <1 | `control_protocols_and_other_combinations` |
| 15 | `src/classify.rs` | fingerprint: bMaxSlotIndex test dropped | `each_value_of_the_fingerprint_alone_separates_iccd_bulk_from_ccid` |
| 16 | `src/classify.rs` | fingerprint: voltage test dropped | `each_value_of_the_fingerprint_alone_separates_iccd_bulk_from_ccid`, `one_value_off_the_fingerprint_is_ccid` |
| 17 | `src/classify.rs` | fingerprint: low word 0840 -> mask 0x00FF | `each_value_of_the_fingerprint_alone_separates_iccd_bulk_from_ccid`, `iccd_fingerprint_on_a_bulk_interface_is_a_heuristic_iccd_verdict` |
| 18 | `src/classify.rs` | fingerprint: busy slots test dropped | `each_value_of_the_fingerprint_alone_separates_iccd_bulk_from_ccid`, `one_value_off_the_fingerprint_is_ccid` |
| 19 | `src/ccid.rs` | CCID validate enforces bulk size list | `bulk_packet_sizes_outside_the_standards_lists_are_not_a_ccid_violation` |
| 20 | `src/classify.rs` | A7 threshold <2 -> ==1 (zero endpoints no longer Unknown) | `control_protocols_and_other_combinations` |
| 21 | `src/config.rs` | global walk does not stop at an interface | `global_descriptors_are_those_between_the_header_and_the_first_interface`, `global_descriptors_end_at_an_association_as_well` |
| 22 | `src/config.rs` | global walk does not stop at an association | `global_descriptors_end_at_an_association_as_well` |
| 23 | `src/config.rs` | global walk starts at the header, not after it | `a_configuration_with_no_interface_has_everything_after_the_header_as_global`, `global_descriptors_are_those_between_the_header_and_the_first_interface` and 2 more |
| 24 | `src/build.rs` | encoder: wTotalLength patched at offset 4 | `a_built_configuration_with_an_association_parses_and_groups`, `a_total_that_does_not_fit_wtotallength_is_refused` and 2 more |
| 25 | `src/build.rs` | encoder: total limit > becomes >= | `a_total_that_does_not_fit_wtotallength_is_refused` |
| 26 | `src/build.rs` | encoder: raw length check < 2 becomes < 1 | `a_raw_descriptor_must_carry_its_own_length` |
| 27 | `src/build.rs` | encoder: raw length byte not compared | `a_raw_descriptor_must_carry_its_own_length` |
| 28 | `src/build.rs` | encoder: wLcdLayout written big-endian | `each_encoder_writes_the_constructed_vector_of_its_table`, `encoded_class_descriptor_reads_back_each_field_at_its_own_offset` |
| 29 | `src/build.rs` | encoder: dwMaxCCIDMessageLength at 45 | `each_encoder_writes_the_constructed_vector_of_its_table`, `encoded_class_descriptor_reads_back_each_field_at_its_own_offset` and 1 more |
| 30 | `src/build.rs` | encoder: other-speed type ignored | `each_encoder_writes_the_constructed_vector_of_its_table` |
| 31 | `src/build.rs` | encoder: endpoint wMaxPacketSize big-endian | `each_encoder_writes_the_constructed_vector_of_its_table`, `encoded_interface_association_and_endpoint_fields_read_back_each_at_its_own_offset` and 1 more |
| 32 | `src/build.rs` | every encoder writes 9 as `bLength` | `a_built_configuration_with_an_association_parses_and_groups`, `each_encoder_writes_the_constructed_vector_of_its_table` and 4 more |
| 33 | `src/build.rs` | encoder: association function class and subclass swapped | `a_built_configuration_with_an_association_parses_and_groups`, `each_encoder_writes_the_constructed_vector_of_its_table` and 1 more |
| 34 | `src/build.rs` | builder: needed bytes not offset by what is written | `the_builder_refuses_what_does_not_fit_and_appends_nothing` |
| 35 | `src/build.rs` | the output check grants one byte less than the length asked for | `a_built_configuration_with_an_association_parses_and_groups`, `a_raw_descriptor_must_carry_its_own_length` and 8 more |
| 36 | `src/config.rs` | global walk: error arm swallowed | `global_descriptors_report_a_framing_error_once_and_stop` |
| 37 | `src/build.rs` | `MAX_STRING_UNITS` 126 -> 127 | `a_string_of_126_units_fits_and_127_does_not`, `a_langid_list_is_limited_like_a_string` |
| 38 | `src/build.rs` | string units written big-endian | `a_string_is_written_as_length_type_three_and_little_endian_units_without_a_terminator` and 2 more |
| 39 | `src/build.rs` | string descriptor type byte 3 -> 2 | same three |
| 40 | `src/build.rs` | string limit `>` -> `>=` | `a_string_of_126_units_fits_and_127_does_not`, `a_langid_list_is_limited_like_a_string` and 1 more |
| 41 | `src/build.rs` | `build_vec` does not truncate to the written length (run with `--features alloc`) | `build_vec_returns_exactly_the_bytes_the_slice_builder_writes`, `build_vec_with_nothing_pushed_is_the_header` |
| 42 | `src/build.rs` | string encoded per `char` as one unit, not UTF-16 | `a_string_is_written_as_length_type_three_and_little_endian_units_without_a_terminator`, `the_limit_counts_units_not_characters` and 1 more |
| 43 | `src/iccd.rs` | ICCD `bLength` compared with itself instead of 36h | `iccd_fixes_b_length_at_36h` |
| 44 | `src/codes.rs` | bit 7 of a received type byte not masked | `bit_7_of_a_received_descriptor_type_is_ignored` |
| 45 | `src/config.rs` | `is_other_speed` compares the raw type byte | `bit_7_of_a_received_descriptor_type_is_ignored` |
| 46 | `src/config.rs` | type 0x21 typed whatever the interface class | `n_hid_class_keeps_type_0x21_out_of_the_ccid_parser`, `a_class_descriptor_after_a_malformed_interface_is_not_typed_by_the_one_before` |
