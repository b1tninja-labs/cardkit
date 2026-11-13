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
| `apdu-core` | NIST SP 800-73-5 Part 2 worked examples, CCID 1.1 §7.3; ISO/IEC 7816-4 (not in corpus) | `crates/apdu-core/ROADMAP.md` | 22 | 9 | 7 | 74 |
| `apdu-exchange` | NIST SP 800-73-5 Part 2 §3 and A.3, CCID 1.1 §3.2, §7.3; ISO/IEC 7816-3 and -4, PC/SC (not in corpus) | `crates/apdu-exchange/ROADMAP.md` | 22 | 11 | 8 | 54 |
| `ccid-usb` | USB CCID 1.1 §3, §5, §6, §7; ISO/IEC 7816 and a real USB backend not in corpus | `crates/ccid-usb/ROADMAP.md` | 39 | 1 | 12 | 63 |

## Across the crates

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | The crates build on Rust 1.85, the declared MSRV | `docs/msrv.md` | none: only stable 1.99 and a nightly are installed; the crates avoid let chains by hand, which is not a test |
| [open] | The crates are checked against bytes from a real reader and a real card trace | none | none: every byte string is constructed from the field tables, none from a device |
| [open] | The source tables were read from a rendered page | none | none: the layout extraction shifts cells between rows, so each crate re-derived its tables from `pdftotext -raw`, which comes from the same text layer as the layout text; no page image was viewed |
| [unread] | `apdu-core`: extended-length framing, the command-length decoding rule, the 62/63/64/65/67-6F status groupings, `6Cxx`, the CLA chaining bit and INS `C0` rest on ISO/IEC 7816-4, which is not in the corpus | ISO/IEC 7816-4:2020 clauses 5 and 7 (not in corpus) | 9 `[unread]` rows in `crates/apdu-core/ROADMAP.md`; the short forms, Le `00` = 256 and the 261-byte limit are `[ok]` because SP 800-73-5 Part 2 Table 24 and CCID §7.3 show them |
| [ok] | `apdu-exchange` reassembles a 1,856-byte object from 256-byte GET RESPONSE pieces, the case `piv-card` gets wrong, and replays the SP 800-73-5 Part 2 A.3 chain byte for byte | SP 800-73-5 Part 2 §3 and A.3, Table 24 | `crates/apdu-exchange/tests/traffic.rs::a_1856_byte_object_is_reassembled_from_256_byte_pieces`, `tests/sp800_73_vectors.rs::table_24_chain_then_61_08_then_get_response_08` (over a scripted mock: no real reader has been used) |
| [unread] | `apdu-exchange`: the `6Cxx` resend, the stop on an intermediate chain error, and the CLA of GET RESPONSE rest on ISO/IEC 7816-3 and -4, which are not in the corpus; Part 2 never mentions `6Cxx` | ISO/IEC 7816-3, 7816-4 clauses 5 and 7 (not in corpus) | 11 `[unread]` rows in `crates/apdu-exchange/ROADMAP.md`; the GET RESPONSE CLA follows the command except for secure messaging, where Part 2 shows `00 C0` after a `0C` command |
| [ok] | `ccid-usb` runs the CCID protocol over a `UsbBulk` trait and implements `Transmit`: sequence numbering, slot and sequence echo, time extension, chained blocks | CCID 1.1 §3.1.3, §6.1.4, §6.2, §7.3 | `crates/ccid-usb/tests/commands.rs` and `tests/setup.rs` (over a scripted mock; no real reader, and no real USB backend exists yet) |
| [open] | `pcsc-transport`: a crate holding the PC/SC `Transmit` that now lives inside `piv-card` | `docs/design/layers.md` | not extracted; the PC/SC behaviour has no source in the corpus |
| [open] | `piv-card` moves onto these crates and drops its own copies of the AID, object IDs and status words | `docs/design/layers.md` | not started; `piv-card` is outside the portfolio and its plan is blocked on owner decisions |
| [open] | The slot 9E note: whether SP 800-73-5 forbids RSA decryption on 9E | SP 800-73-5 Part 2 §3.2.4 | the design reads "Exponentiation SHALL NOT be allowed on 9A, 9C, 9E" as the ECDH exponentiation parameter (tag 85), not RSA; one reading, not yet checked against the PDF by a second reader |
| [open] | cardkit is registered in the portfolio | `PORTFOLIO.md` | not done |
