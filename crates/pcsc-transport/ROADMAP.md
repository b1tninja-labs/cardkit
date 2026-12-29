# pcsc-transport roadmap

Sources: PC/SC Workgroup Interoperability Specification, cited `PC/SC Part n §x`, read through the `primarysource`
`pcsc` collection on 2026-12-29. The tests are in `tests/card.rs`, are ignored by default, and were run that day against
`pcsc-lite` with vsmartcard's `vpcd` reader and `piv-applet` as the card.

Status: `[ok]` the named test exists, passes, and failed when the code it covers was deliberately broken;
`[unread]` the test passes but the anchor could not be read cleanly from the source; `[open]` not done.

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [ok] | One `transmit` carries one command and returns the whole response of the card, data and status word | PC/SC Part 5 §3.2.5.2 | card::a_piv_card_is_selected_and_read_through_a_transaction [broke: the response one byte short; failed] |
| [ok] | A `61xx` reaches the host, and an object longer than one response is reassembled by `apdu_exchange::exchange` | PC/SC Part 3 §3.1.2.1.2 | card::a_long_object_is_reassembled [broke: the response one byte short; failed] |
| [ok] | A transaction keeps a second connection waiting until it is dropped | PC/SC Part 5 §3.2.5.2 | card::a_transaction_keeps_another_connection_waiting [broke: no transaction taken; failed] |
| [ok] | `disconnect(LeaveCard)` keeps a verified PIN; dropping the transport resets the card | PC/SC Part 5 §3.2.5.2 | card::leaving_the_card_keeps_the_pin_and_dropping_resets_it [broke: disconnect always reset; failed] |
| [open] | Run against a physical reader, `WinSCard` and macOS | PC/SC Part 3 §3.1.2 | none |
| [open] | A case 4 command under T=0: a reader subsystem is not required to accept one, and the transport sends what it is given | PC/SC Part 3 §3.1.2.1.2 | none |
| [open] | Extended length through `with_capabilities` | PC/SC Part 3 §3.1.2 | none |
| [open] | CI runs the card tests; it only builds them, as no card program is in the repository | none | none |
