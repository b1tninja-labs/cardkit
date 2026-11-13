# cardkit roadmap

Three dependency-free crates for the layers under a USB smart-card reader, each built from a primary source and
specified in `docs/design/`. The rows for each crate live in that crate's own `ROADMAP.md`, in the same
`Status | Obligation | Anchor | Test` form; this file holds only what spans crates, so no row is written twice.

Status: `[ok]` the named test exists, passes, and failed when the code it covers was deliberately broken;
`[unread]` the test passes but the anchor could not be read cleanly from the source; `[open]` not done.

| Crate | Source | Roadmap | `[ok]` | `[unread]` | `[open]` | Tests |
|---|---|---|---|---|---|---|
| `usb-descriptors` | USB 2.0 ch. 9, CCID 1.1 §5.1, ICCD 1.0 | `crates/usb-descriptors/ROADMAP.md` | 49 | 10 | 8 | 72 |
| `ccid-proto` | USB CCID 1.1 §6 | `crates/ccid-proto/ROADMAP.md` | 68 | 4 | 15 | 70 |
| `piv-model` | NIST SP 800-73-5 Parts 1 and 2, SP 800-78-5 | `crates/piv-model/ROADMAP.md` | 37 | 2 | 6 | 68 |

## Across the crates

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | The crates build on Rust 1.85, the declared MSRV | `docs/msrv.md` | none: only stable 1.99 and a nightly are installed; the crates avoid let chains by hand, which is not a test |
| [open] | The crates are checked against bytes from a real reader and a real card trace | none | none: every byte string is constructed from the field tables, none from a device |
| [open] | The source tables were read from a rendered page | none | none: the layout extraction shifts cells between rows, so each crate re-derived its tables from `pdftotext -raw`, which comes from the same text layer as the layout text; no page image was viewed |
| [open] | `apdu-core`: short and extended APDU framing, status-word classification, chaining helpers | `docs/design/layers.md` | not built; anchor is ISO/IEC 7816-4, which is not in the corpus, so those rows start `[unread]` |
| [open] | `apdu-exchange`: a `Transmit` trait and the GET RESPONSE (61xx), wrong-Le (6Cxx) and command-chaining loop | `docs/design/layers.md`; SP 800-73-5 Part 2 §3 | not built; `piv-card` today transmits once, so an object over 256 bytes fails |
| [open] | `ccid-usb` and `pcsc-transport`: two interchangeable transports behind `Transmit` | `docs/design/layers.md` | not built; the PC/SC behaviour has no source in the corpus |
| [open] | `piv-card` moves onto these crates and drops its own copies of the AID, object IDs and status words | `docs/design/layers.md` | not started; `piv-card` is outside the portfolio and its plan is blocked on owner decisions |
| [open] | The slot 9E note: whether SP 800-73-5 forbids RSA decryption on 9E | SP 800-73-5 Part 2 §3.2.4 | the design reads "Exponentiation SHALL NOT be allowed on 9A, 9C, 9E" as the ECDH exponentiation parameter (tag 85), not RSA; one reading, not yet checked against the PDF by a second reader |
| [open] | cardkit is registered in the portfolio | `PORTFOLIO.md` | not done |
