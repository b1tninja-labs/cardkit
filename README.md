# cardkit

Small Rust crates for the layers under a USB smart-card reader, each built from a primary source and none doing
any I/O. They parse and build bytes; the caller supplies the buffers, the USB pipe and the card.

All seven crates are `#![no_std]`, take no dependencies other than each other, forbid `unsafe`, and build on
Rust 1.85 with edition 2024. The one exception is the optional `pcsc` feature of `apdu-exchange`, off by default:
it needs `std`, does I/O and depends on [pcsckit](https://github.com/b1tninja-labs/pcsckit), where the `unsafe`
code is. `pcsckit` has to be checked out beside this repository even with the feature off. They are not published to crates.io. Repository:
<https://github.com/b1tninja-labs/cardkit> (public since 2026-11-14).

| Crate | What it is | Source |
|---|---|---|
| `usb-descriptors` | USB standard descriptors and the CCID/ICCD class descriptor, parsed from bytes | USB 2.0 ch. 9, CCID 1.1 §5.1, ICCD 1.0 |
| `ccid-proto` | CCID bulk and interrupt messages, encode and decode | USB CCID 1.1 §6 |
| `ccid-usb` | The CCID command protocol over a caller-supplied `UsbBulk` pipe; implements `apdu_exchange::Transmit` | USB CCID 1.1 §3, §5, §6, §7 |
| `apdu-core` | Short and extended APDU framing, status-word classes, command chaining, GET RESPONSE | ISO/IEC 7816-4:2005, 7816-3:2006, NIST SP 800-73-5 Part 2, CCID 1.1 §7.3 |
| `apdu-exchange` | The `Transmit` trait and the loop that chains a command, follows `61xx` with GET RESPONSE and retries once after `6Cxx` | the same, plus CCID 1.1 §3.2 |
| `piv-model` | The PIV data model: objects, key references, algorithm ids, status words, command headers | NIST SP 800-73-5 Parts 1 and 2, SP 800-78-5 |
| `piv-applet` | The card side of the PIV application: command APDU in, response APDU out, keys behind a `KeyBackend` trait, written objects in an `ObjectStore` | NIST SP 800-73-5 Parts 1 and 2, SP 800-78-5, ISO/IEC 7816 |

## Layers

```
 application
   |
   |-- piv-model          what the PIV standard names: objects, key references, algorithms, status words
   |
   |-- apdu-exchange      Transmit trait + the exchange loop (chaining, 61xx, 6Cxx)
   |       '-- apdu-core        APDU encode/decode, status classes, chaining helpers
   |
   '-- a transport that implements Transmit, for example ccid-usb
           |-- ccid-proto         CCID messages (PC_to_RDR_*, RDR_to_PC_*, interrupt-IN)
           |-- usb-descriptors    configuration descriptors, CCID class descriptor, exchange level
           '-- apdu-exchange      (the Transmit trait it implements)
```

`piv-model` does not depend on any other crate here, and only `piv-applet` (the card side, on `apdu-core` and
`piv-model`, not shown above) depends on it: PIV meaning is kept out of the transport layers. `ccid-proto` and `usb-descriptors` are leaves. A real USB backend (an adapter that
implements `UsbBulk` over a host USB stack) and a PC/SC `Transmit` are not written; `docs/design/layers.md` is the
layering note this split comes from.

## Status

Early, and honest about what it has been checked against.

- Every byte string in the tests is either taken from a standard's worked example or constructed by hand from the
  standard's field tables, and is labelled as such. No trace from a real reader is used by any test.
- The one real PIV card that informed the design was read only through a separate prototype (`piv-card`, not in
  this repository), on one device. `ccid-usb` has been run only against a scripted mock of the USB pipe: it
  has never talked to a real reader, and no real USB backend exists yet.
- The roadmaps record, row by row, what is `[ok]` (a named test exists, passes, and failed when the code it covers
  was deliberately broken), `[unread]` (the test passes but the anchor could not be read cleanly from the source)
  and `[open]`. Read `ROADMAP.md`, the per-crate `crates/*/ROADMAP.md`, and `docs/matrix.md` (every row by standard and
  clause, generated) before relying on a crate.

## Examples

Both are doc-tests, so `cargo test` runs them. `apdu-exchange` drives any `Transmit`; here a stand-in card
answers every command with two bytes and `90 00`:

```rust
use apdu_core::Command;
use apdu_exchange::{Buffers, Capabilities, Policy, Transmit, exchange};

struct Echo; // a card that answers every command `01 02 90 00`
impl Transmit for Echo {
    type Error = core::convert::Infallible;
    fn capabilities(&self) -> Capabilities { Capabilities::SHORT_APDU }
    fn transmit(&mut self, _command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        response[..4].copy_from_slice(&[1, 2, 0x90, 0x00]);
        Ok(4)
    }
}

let (mut tx, mut rx, mut out) = ([0u8; 300], [0u8; 300], [0u8; 16]);
let cmd = Command::new(0x00, 0xCB, 0x3F, 0xFF).with_le(256);
let reply = exchange(
    &mut Echo, &cmd, &Policy::DEFAULT,
    Buffers { command: &mut tx, response: &mut rx }, &mut out,
).unwrap();
assert_eq!(reply.data, [1, 2]);
assert!(reply.status.is_success());
```

`piv-model` is lookup tables with their citations:

```rust
use piv_model::{DataObject, KeyRef, StatusKind, StatusWord};

let tag = DataObject::Chuid.tag();
assert_eq!(tag.as_bytes(), [0x5F, 0xC1, 0x02]);
assert_eq!(DataObject::from_tag(tag.as_bytes()), Some(DataObject::Chuid));
assert_eq!(DataObject::PivAuthCert.certificate_slot(), Some(KeyRef::PIV_AUTH));

let sw = StatusWord::from_bytes(0x63, 0xC2); // verification failed, two retries left
assert_eq!(sw.retries_left(), Some(2));
assert_eq!(sw.kind(), StatusKind::RetriesLeft(2));
```

## The primary-source rule

Each crate is anchored to a standard it was built from, and every type and constant that comes from one cites it by
section in its doc comment (`CCID 1.1 §6.1.4`, `SP 800-73-5 Part 2 §3.1.2`). Section numbers and normative wording
are read from the standard, not recalled. Where a source was not available the anchor says `(not in corpus)` and
the row is `[unread]` or `[open]`: PC/SC is such a source, and later editions of ISO/IEC 7816-4 than the 2005 text
were not read. `docs/design/` holds the specification each crate was written from, with line citations into text
extractions of the PDFs; those extractions garble tables, and each design document says which tables were
re-derived and how.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps
    python tools/matrix.py --check

`docs/matrix.md` is generated from the ROADMAP tables: after changing a row run `python tools/matrix.py`.
`tools/matrix.py` uses the Python standard library only. See `CONTRIBUTING.md`, `docs/layout.md` and, for the
Rust version and what was measured on which targets, `docs/msrv.md`.

## Licence

Apache-2.0; see `LICENSE`.

Building needs a checkout of [pcsckit](https://github.com/b1tninja-labs/pcsckit) beside this repository. The `pcsc`
feature of `apdu-exchange` uses it to reach a card through the system's PC/SC service (Windows and Linux).
