# piv-applet

The card side of the PIV Card Application of NIST SP 800-73-5 Part 2: one command APDU in, one response APDU out.
`#![no_std]`, no allocation, no keys, `unsafe` forbidden by the workspace lint table. Specified by
`docs/design/piv-applet.md`; the status of every obligation is in `ROADMAP.md`.

This is rung V3: SELECT of the PIV application; GET DATA under each object's read rule, and of the Discovery Object
(`7E`); VERIFY of the PIV Card
Application PIN (key reference `80`) with its retry counter and security status; CHANGE REFERENCE DATA of the PIN and
of the PIN Unblocking Key (PUK, `81`), and RESET RETRY COUNTER, which unblocks the PIN with the PUK; GENERAL AUTHENTICATE with the
asymmetric keys, with command chaining; authentication of the PIV Card Application Administrator with key `9B`, and
PUT DATA and GENERATE ASYMMETRIC KEY PAIR behind it; and GET RESPONSE of a response over 256 bytes.
MANAGE CHANNEL opens and closes logical channels 1 to 19 (ISO/IEC 7816-4:2005 §7.1.2; SP 800-73-5 says nothing of
them), each with its own selection and security status over one card-wide PIN retry counter. A host uses them only if
the Answer-to-Reset or EF.ATR says so: put `CHANNEL_CAPABILITY_BITS` in the third software function table, which this
crate does not write.
The private keys and `9B` are behind the `KeyBackend` trait (`with_backend`), which the crate does not implement
beyond `NoKeys`; for `9B` it needs `random`, `encrypt_block` and `decrypt_block`. PUT DATA writes to an `ObjectStore`
(`with_store`), which the crate does not implement beyond `NoStore`. Secure messaging is refused with `68 82`, an unknown instruction with
`6D 00`. No CCID side.

The PIN, the PUK (`with_puk`, 8 bytes of any value, retry value 1 to 15) and their retry counters live in the applet
value: keep the value for as long as the card is meant to remember them. `reset` is a card reset; it clears the security
statuses and keeps the reference data and counters. To remember them longer, store `pin_reference_data`,
`puk_reference_data`, `pin_retries_left` and `puk_retries_left` yourself after each command, before the response leaves,
and give them back with `with_pin_retries_left` and `with_puk_retries_left`; a count of 0 is blocked. The first two are
secrets.

The Discovery Object is served only if asked for (`with_discovery`) and only with a PIN. It is `DISCOVERY_OBJECT`,
whose PIN Usage Policy is `40 00`: the PIV Card Application PIN alone, no Global PIN, OCC, pairing code or VCI. It is
optional for a card with none of those (SP 800-73-5 Part 1 §3.3.2); put it under your Security Object if you serve it.

For Yubico's clients (libykpiv, yubikey-manager, piv-go), `with_yubikey_compatibility([5, 2, 4])` adds, off by
default, the 5-byte AID, GET VERSION, GET RESPONSE without Le, data for a SELECT or GET DATA without Le (which without
it is `90 00` and no data) and the key policies of GENERATE that match what the
applet enforces. Give a version below 5.3.0 and a `9B` key of 3-key Triple DES, which these clients assume.
yubico-piv-tool, yubikey-manager, OpenSC and piv-go were run against it once, by hand (`ROADMAP.md`, "YubiKey
compatibility"). The ATR your transport presents matters to them: give one with historical bytes, and not one whose
T0 high nibble is `F`.

## Dependencies

`apdu-core` (`Command::parse`, `Response::encode_into`, and `CardChannels` for logical channels) and `piv-model` (the AID, the object table, the per-command
CLA and INS values, the status words, and the `7C`, `AC` and `7F49` templates). The dev-dependency `apdu-exchange` is the host peer of the tests: the real
`exchange` loop talks to the applet over an in-memory `Transmit`. No TPM, no `tpmkit`.

## Use

The PIN below is a made-up test value.

```rust
use piv_applet::PivApplet;
let mut applet = PivApplet::new().with_pin(b"000000", 3).unwrap();
let mut out = [0u8; piv_applet::MAX_RESPONSE_LEN];
let n = applet.process(&[0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xC1, 0x02, 0x00], &mut out).unwrap();
// not selected yet: 6A 82
assert_eq!(&out[..n], [0x6A, 0x82]);
```
