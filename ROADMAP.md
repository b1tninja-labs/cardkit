# cardkit roadmap

Seven crates for the layers under a USB smart-card reader and the two sides of the PIV application, each built from a
primary source (`docs/design/`), with no dependencies outside the workspace. The rows for each crate live in that crate's own `ROADMAP.md`, in the same
`Status | Obligation | Anchor | Test` form; this file holds only what spans crates, so no row is written twice.

Status: `[ok]` the named test exists, passes, and failed when the code it covers was deliberately broken;
`[unread]` the test passes but the anchor could not be read cleanly from the source; `[open]` not done.

| Crate | Source | Roadmap | `[ok]` | `[unread]` | `[open]` | Tests |
|---|---|---|---|---|---|---|
| `usb-descriptors` | USB 2.0 ch. 9, CCID 1.1 §5.1, ICCD 1.0 | `crates/usb-descriptors/ROADMAP.md` | 68 | 4 | 1 | 121 |
| `ccid-proto` | USB CCID 1.1 §6 | `crates/ccid-proto/ROADMAP.md` | 83 | 1 | 12 | 97 |
| `piv-model` | NIST SP 800-73-5 Parts 1 and 2, SP 800-78-5 | `crates/piv-model/ROADMAP.md` | 67 | 1 | 2 | 119 |
| `apdu-core` | NIST SP 800-73-5 Part 2 worked examples, CCID 1.1 §7.3; ISO/IEC 7816-4:2005 and 7816-3:2006 (read from a local copy of the text) | `crates/apdu-core/ROADMAP.md` | 144 | 2 | 15 | 284 |
| `apdu-exchange` | NIST SP 800-73-5 Part 2 §3 and A.3, CCID 1.1 §3.2, §7.3; ISO/IEC 7816-3:2006 and 7816-4:2005 (re-read 2026-12-25 in primarysource; the 2026-12-15 reading was from a copy that was later lost); PC/SC (not in corpus) | `crates/apdu-exchange/ROADMAP.md` | 195 | 12 | 31 | 425 |
| `ccid-usb` | USB CCID 1.1 §3, §5, §6, §7; ISO/IEC 7816 and a real USB backend not in corpus | `crates/ccid-usb/ROADMAP.md` | 148 | 14 | 11 | 266 |
| `piv-applet` | NIST SP 800-73-5 Parts 1 and 2 (SELECT, GET DATA, VERIFY, CHANGE REFERENCE DATA, RESET RETRY COUNTER, GENERAL AUTHENTICATE, PUT DATA, GENERATE ASYMMETRIC KEY PAIR), SP 800-78-5, FIPS 201-3 §2.9.3, ISO/IEC 7816-3:2006 §12.2.1; ISO/IEC 7816-4:2005 §5.1, §7.1, §7.6.1 (served as `iso:7816-4@2005`); ITU-T X.690 (02/2021) §8.1.3 | `crates/piv-applet/ROADMAP.md` | 112 | 0 | 74 | 224 |

## Across the crates

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | The crates build and their tests pass on Rust 1.85.0, the declared MSRV | `docs/msrv.md` | `cargo +1.85.0 test` passes for the whole workspace (run by hand on 2026-11-13; the `msrv` job of GitHub Actions run 43543617695 on `main`, 2026-11-14, ran `cargo test` on 1.85 for the workspace and concluded success). Clippy on 1.85.0 is a separate row in `crates/ccid-proto/ROADMAP.md`, now passing after two parenthesisations |
| [open] | The crates are checked against bytes from a real reader and a real card trace | none | partly: `crates/ccid-usb/tests/captured.rs` and `crates/piv-model/tests/captured.rs` replay bytes from one reader and one card (descriptors, slot changes, failed power-ons, ATR against the parameters set, SELECT); every other byte string is constructed from the field tables, and of GET DATA only the CHUID (its GUID zeroed) and an empty certificate object are replayed, and no response chaining or T=1 block has been captured |
| [open] | The source tables were read from a rendered page | none | none: the layout extraction shifts cells between rows, so each crate re-derived its tables from `pdftotext -raw`, which comes from the same text layer as the layout text; no page image was viewed |
| [ok] | `apdu-core`'s extended-length framing, length decoding, status groupings (including `66xx`), `6Cxx` and INS `C0` agree with ISO/IEC 7816-4:2005 and 7816-3:2006 | ISO/IEC 7816-4:2005 §5.1, §5.1.3, §7.6.1; ISO/IEC 7816-3:2006 §12.1.3 | `crates/apdu-core/tests/` (rows in its ROADMAP); one row stays `[unread]`: the class range, which is documentation only (the header-only form label is now `[ok]` as a documented convention, the standard being silent on it). Later editions of 7816-4 were not read |
| [ok] | `apdu-exchange` reassembles a 1,856-byte object from 256-byte GET RESPONSE pieces, the case `piv-card` gets wrong, and replays the SP 800-73-5 Part 2 A.3 chain byte for byte | SP 800-73-5 Part 2 §3 and A.3, Table 24 | `crates/apdu-exchange/tests/traffic.rs::a_1856_byte_object_is_reassembled_from_256_byte_pieces`, `tests/sp800_73_vectors.rs::table_24_chain_then_61_08_then_get_response_08` (over a scripted mock: no real reader has been used) |
| [unread] | `apdu-exchange`: the chain-stop rule, the single `6Cxx` retry and a `6Cxx` answering GET RESPONSE are crate policy where ISO/IEC 7816 is silent or optional, and were re-read and broken on 2026-12-25 (now `[ok]`). Still `[unread]`: resend safety for volatile state (no test), PC/SC behaviour (not in corpus), two T=1 rows whose behaviour is not fully tested, and the T0Driver state gate | ISO/IEC 7816-4:2005 §5.1.1.1, §5.1.3; 7816-3:2006 §12.2 (silent); PC/SC (not in corpus) | the rows of this kind in `crates/apdu-exchange/ROADMAP.md`, which has 12 `[unread]` rows in all (it had 20 before the 2026-12-25 re-read, and later work added rows of its own). GET RESPONSE now carries the command's CLA unchanged (ISO/IEC 7816-4 §5.1.3), with `Fixed(0x00)` for the PIV profile, which sends `00 C0` after a `0C` command |
| [ok] | `ccid-usb` runs the CCID protocol over a `UsbBulk` trait and implements `Transmit`: sequence numbering, slot and sequence echo, time extension, chained blocks | CCID 1.1 §3.1.3, §6.1.4, §6.2, §7.3 | `crates/ccid-usb/tests/commands.rs` and `tests/setup.rs` (over a scripted mock; no real reader, and no real USB backend exists yet) |
| [open] | `pcsc-transport`: a crate holding the PC/SC `Transmit` that now lives inside `piv-card` | `docs/design/layers.md` | not extracted; the PC/SC behaviour has no source in the corpus |
| [open] | `piv-card` moves onto these crates and drops its own copies of the AID, object IDs and status words | `docs/design/layers.md` | not started; `piv-card` is a separate prototype outside this repository |
| [open] | The slot 9E note: whether SP 800-73-5 forbids RSA decryption on 9E | SP 800-73-5 Part 2 §3.2.4 | the design reads "Exponentiation SHALL NOT be allowed on 9A, 9C, 9E" as the ECDH exponentiation parameter (tag 85), not RSA; one reading, not yet checked against the PDF by a second reader |
