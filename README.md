# cardkit

Small, dependency-free Rust crates for the layers under a USB smart-card reader, each built from a primary source.

| Crate | What it is | Source |
|---|---|---|
| `usb-descriptors` | USB standard descriptors and the CCID class descriptor, parsed from bytes | USB 2.0 ch. 9, CCID 1.1 §5.1, ICCD 1.0 |
| `ccid-proto` | CCID bulk and interrupt messages, encode and decode | USB CCID 1.1 §6 |
| `piv-model` | The PIV data model: objects, key references, algorithm ids, status words | NIST SP 800-73-5 Parts 1 and 2, SP 800-78-5 |

`docs/design/` holds the specification each crate was built from, with section and line citations.
Nothing here is published.
