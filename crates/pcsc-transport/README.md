# pcsc-transport

An [`apdu_exchange::Transmit`](../apdu-exchange) over PC/SC, so `apdu_exchange::exchange` can drive a card in any
reader the operating system knows.

It is the one crate in this workspace that does I/O, needs `std` and links a system library. Every other crate stays
`#![no_std]` and does none. It uses the [`pcsc`](https://crates.io/crates/pcsc) crate, because calling `SCard*`
directly would need `unsafe`, which the workspace forbids.

| Platform | Library | To build |
|---|---|---|
| Windows | `WinSCard` | nothing extra |
| macOS | PCSC framework | nothing extra |
| Linux | `pcsc-lite` | `libpcsclite-dev` and `pkgconf` (Debian names) |

## What it does

- `list_readers` returns the reader names as the service gives them.
- `PcscTransport::connect` connects shared, T=0 or T=1; `connect_with` chooses. Dropping the transport **resets the
  card**; `disconnect` chooses otherwise.
- `PcscTransport::transaction` keeps other applications off the card until it is dropped. Take one around commands
  that depend on each other: SELECT and what follows, VERIFY and what it unlocks, a chain, GET RESPONSE.
- One `transmit` is one `SCardTransmit`. Chaining, GET RESPONSE and the retry after `6Cxx` are `apdu-exchange`'s.
- It reports short APDUs with the host resolving `61xx` and `6Cxx`. `with_capabilities` turns extended length on for
  a reader and card known to take it.

## Tests

The tests need a running PC/SC service and a card, so `cargo test` skips them:

```sh
CARDKIT_PCSC_READER="Virtual PCD 00 00" cargo test -p pcsc-transport -- --ignored --test-threads=1
```

`CARDKIT_PCSC_TEST_PIN` adds the test that verifies a PIN; set it only for a test card. They have been run against
`pcsc-lite` with vsmartcard's virtual reader and `piv-applet` as the card, never against a physical reader, `WinSCard`
or macOS. See `ROADMAP.md`.
