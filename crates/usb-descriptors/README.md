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
| Configuration | `Configuration::parse`, then `raw_descriptors()`, `descriptors()` or `interfaces()` (`InterfaceView`) |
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

1. No builders: `Encode`, `ConfigurationBuilder`, `BuildError`, `Error::Build` and the `alloc`
   and `std` features were not built (the task asked for no allocation). `Error` implements
   `core::error::Error`, so no `std` feature is needed.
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

Each was applied once to `src/iccd.rs`, the named test failed, and the change was reverted.

| Check | Mutation | Failing test |
|---|---|---|
| ICCD endpoint count, protocol 00h | accept 4 | `iccd_endpoint_count_depends_on_the_protocol` |
| ICCD endpoint count, protocol 01h | `== 0` to `<= 1` | same |
| ICCD endpoint count, protocol 02h | `<= 1` to `<= 2` | same |
| ICCD Interrupt-IN interval | zero test became `== 1` | `iccd_interrupt_in_interval_must_be_nonzero` |
| ICCD Interrupt-IN interval | direction test removed | same |
