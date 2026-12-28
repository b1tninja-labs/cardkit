# piv-applet: the card side of the PIV application (rung V0 design, rungs V1 to V3 built)

Written 2026-12-15, V3 added 2026-12-25, CHANGE REFERENCE DATA and RESET RETRY COUNTER 2026-12-27. Source of the idea: `tpmkit/docs/notes/virtual-smartcard.md` (a research note outside this
repository, ladder rungs V0 and V1) and `tpmkit/docs/notes/shared-signing-interface.md`. Nothing about a TPM is stated
here, and `piv-applet` has no dependency on `tpmkit`.

## 1. What the crate is

A pure state machine for the PIV Card Application of NIST SP 800-73-5 Part 2: **one command APDU in, one response
APDU out**, no I/O, no allocation, `#![no_std]`, `unsafe` forbidden. The crate is to the card what `apdu-exchange` is
to the host: the same wire bytes, the other direction. It owns no transport and no clock, and in the finished design
it holds no key: private-key work goes through a `KeyBackend` trait (section 5) that the applet only calls.

Rung V1 built the skeleton: SELECT of the PIV application and GET DATA of the CHUID and of objects that exist but
are empty. Rung V2 (section 4.1) adds VERIFY of the PIV Card Application PIN with its retry counter and security
status, GET DATA under the object's read rule, and GET RESPONSE of a response over 256 bytes. Rung V3 (section 4.2)
adds GENERAL AUTHENTICATE and GENERATE ASYMMETRIC KEY PAIR; a `ccid-device` crate and any reader the OS can see are later rungs and not part of this crate. CHANGE REFERENCE DATA
and RESET RETRY COUNTER (section 4.5) belong to no rung and are built.

## 2. What it reuses

| From | What | Used for |
|---|---|---|
| `apdu-core` | `Command::parse` (every short and extended case, ISO length decoding), `StatusWord`, and (added for this crate, section 3) `Response::encode_into` | reading the host's bytes, writing the card's |
| `piv-model` | `PIV_AID`, `PIV_AID_TRUNCATED`, `PIV_RID`, `DataObject` (tag lookup, read access, response wrapper), `Command` (INS and allowed CLA of the eight PIV commands), `StatusWord` constants, `header`, `DynamicAuthentication`, `ControlReference`, `PublicKey` | recognising commands and objects, the status words, reading and writing the `7C`, `AC` and `7F49` templates |
| `apdu-exchange` | `exchange`, `Transmit` | **dev-dependency only**: the host peer of the tests. The library does not depend on the host side |

## 3. What `apdu-core` lacked for the card side

Checked on 2026-12-15 by reading `crates/apdu-core/src`, and again on 2026-12-25 after `main` was merged in:

* **Parse a command APDU: present.** `Command::parse(bytes) -> (Command, Form)` decodes cases 1, 2, 3, 4 in the short
  and the extended form and rejects what fits no case.
* **Encode a response APDU: absent.** `Response` had `parse` (host direction) and nothing that wrote one. Added the
  minimum, `Response::encode_into(data, status, out) -> Result<usize, Error>`, in `apdu-core` (the right crate: it is
  PIV-free framing and `apdu-core` already says `Response` is "data followed by SW1 SW2"). Its row and test are in
  `crates/apdu-core/ROADMAP.md`.
* **Responses larger than 256 bytes** are built by the applet, not by `apdu-core`: it needs state (the bytes not yet
  delivered). V1 avoided it with a 250-byte limit; V2 has the `61 xx` path (section 4.1). The pending response is not a
  copy: it is the `53` header and a borrow of the caller's value with an offset, so there is no buffer and no
  allocation. A response computed on the card (V3) has no such value to borrow and is held in a 400-byte buffer of the applet.
  Extended-length responses are still not built.
* **Added by `main`, and not used by the applet:** a BER-TLV reader (`tlv_objects`; it reads and does not build, so the
  applet still writes `53 L value` and reads the tag list itself), the structure of the class byte (`Class`), the
  interindustry instruction names (`Instruction`, `ins_kind`), the named ISO status words (`Specific`, including `6881`,
  `6882` and `6884`), and the builders of GET RESPONSE and ENVELOPE and the T=1 block framing. `Response::encode_into`
  is still the only writer of a response APDU. `piv-model` has no general TLV codec; the applet uses its `7C`, `AC` and `7F49`
  templates, and keeps its own stricter rules on which objects and values they may hold.

## 4. The behaviour and where each word comes from

The table is the V1 design as V2 left it; section 4.1 is what V2 added.

| Command | Behaviour | Status word and source |
|---|---|---|
| SELECT (`00 A4 04 00`, AID) | full or right-truncated AID selects; response is the application property template `61 { 4F AID, 79 { 4F RID } }`; a SELECT without Le selects and gets no data (ISO/IEC 7816-4:2005 §5.1, §7.1.1) | `90 00`; any other AID: `6A 82`, selection unchanged (Part 2 §3.1.1). The RID inside `79` is **unverified** (Table 4 says "See Sec. 2.2, Part 1"; ISO/IEC 7816-4:2005 §5.2.4.2 and §8.2.1.2 allow either) |
| GET DATA (`00 CB 3F FF`, `5C L tag`) | an object with a value: `53 L value`; an object declared empty: `53 00`; the Discovery Object `7E`: itself, not in `53` (section 4.6); a read rule the security status does not satisfy: refused. Without Le an object that would be served gets no data (section 4.7 has the exception) | `90 00`, or `61 xx` (section 4.1); not held: `6A 82`; rule not satisfied: `69 82` (Part 2 §3.1.2 table) |
| GET DATA, tag list length in a long BER form | read like the short form | ISO/IEC 7816-4:2005 §5.2.2.2, Table 8; Part 2 footnote 6 gives Lc `05`, the short form |
| GET DATA, malformed | wrong P1 P2 `6A 86`, bad tag list `6A 80` | Part 1 Table 7; **not in** the GET DATA table of Part 2 §3.1.2, so open |
| CHANGE REFERENCE DATA, RESET RETRY COUNTER | section 4.5 | Part 2 §3.2.2, §3.2.3 |
| an interindustry CLA that indicates secure messaging (`04`, `08`, `0C` and their variants) | refused | `68 82` (Part 2 §4.2.7; ISO/IEC 7816-4:2005 §5.1.1) |
| any INS that is not one of the eight, nor GET RESPONSE `C0` | refused | `6D 00` (ISO/IEC 7816-3:2006 §12.2.1, Table 14) |
| CLA the command does not allow (the channel number apart, section 4.3) | refused | `6E 00` (ISO/IEC 7816-4:2005 §5.1.3, Table 5; its use for a disallowed CLA is this crate's reading, and **open**: §5.1.1.1 gives `68 84` for chaining that is not supported) |
| APDU matching no case | refused | `67 00` (ISO/IEC 7816-3:2006 §12.2.1) |
| Le smaller than the data | `6C xx` with the exact length | ISO/IEC 7816-3:2006 §12.2.1 (the card should not use it in cases 1 and 3); ISO/IEC 7816-4:2005 §5.1.3; SP 800-73-5 Part 2 gives Le `00` for SELECT and GET DATA |
| GET DATA to an unselected card | `6A 82` (VERIFY and the other PIV commands answer `6A 81`, an unknown INS `6D 00`) | **unverified**: neither Part 2 nor ISO/IEC 7816-4:2005 gives a word; both say an application is selected after reset (§2.3.1, §7.1) |

Rules of the crate (not of the standard): the output buffer is the caller's (`MAX_RESPONSE_LEN` bytes always
suffice, a smaller one is `BufferTooSmall`, never a panic); a refusal is a response, not a Rust error; the CHUID
content is not interpreted (a real CHUID has FASC-N, GUID and a signature, Part 1 §3.1.2, and is supplied by the
caller).

### 4.1 V2: VERIFY, security status, GET RESPONSE

| Case | Behaviour | Source |
|---|---|---|
| VERIFY `00 20 00 80 08` padded PIN, right | status TRUE, counter back to the retry value, `90 00` | Part 2 §3.2.1.1 |
| the same, wrong | status FALSE, counter down by one, `63 CX` | Part 2 §3.2.1.1 |
| counter 0, data present | `69 83`, nothing compared or changed | Part 2 §3.2.1 |
| data not in the §2.4.3 form | `6A 80`, nothing changed (the standard also allows `63 CX`; footnote 8 recommends not comparing) | Part 2 §3.2.1.1 |
| P1 `00`, no data | `90 00` if verified, else `63 CX`; a blocked PIN gives `63 C0`, because `69 83` is stated only for a command with data | Part 2 §3.2.1; **open** for the blocked case |
| P1 `FF`, no data | status FALSE, counter unchanged, `90 00` | Part 2 §3.2.1 |
| P1 `FF` with data | `6A 80`, nothing changed | **open**: not stated |
| P1 neither `00` nor `FF` | `6A 86` | Part 2 §3.2.1 |
| any key reference but `80` | `6A 88` | Part 2 §3.2.1: without the Discovery Object no other reference can be verified, and the policy of section 4.6 adds none |
| no PIN configured | `6A 88` | crate rule, **open** |
| not selected | `6A 81` | **open**: no word found; `6A 81` is in the VERIFY table |
| CLA `10` | `68 84` | Part 2 Table 2 footnote 2 (chaining only needed for OCC); ISO/IEC 7816-4:2005 §5.1.1.1. `68 84` is **not in** the VERIFY table |
| GET DATA, read rule "PIN" or "PIN or OCC" | served only while the status is TRUE | Part 1 §3.5 Table 2; Part 2 §2.4 |
| response data over 256 bytes, or more than Le of a long one | the first part and `61 xx`; `xx` is `00` while 256 or more remain | Part 2 §3.1.2; ISO/IEC 7816-4:2005 §5.1.3; Part 2 Appendix A.6 |
| GET RESPONSE `00 C0 00 00 Le` | the next part, at most Le and 256 | ISO/IEC 7816-4:2005 §7.6.1 |
| GET RESPONSE: P1 P2 not `0000`; data or no Le; nothing pending | `6A 86`; `67 00`; `69 85` (the pending response is kept by the first two) | §7.6.1 Table 81 for the first two; `69 85` is **open** |
| any other command, or a reset | the pending response is discarded | ISO/IEC 7816-4:2005 §5.1.3 ("before issuing any other command") |

Security status (Part 2 §2.4.2): the PIV PIN's indicator is an application indicator. It is FALSE after a reset, is
left alone by a SELECT of PIV or of an AID the card does not have (§3.1.1), and would be cleared by selecting another
application, which this card does not have.

Crate rules of V2, not of the standard: one number is both the initial and the reset retry value (the standard names
two, each 10 or less); the counter lives in the applet value and is not persisted (a caller that keeps it gives
it back with `with_pin_retries_left`, 0 meaning blocked); `process` that returns
`BufferTooSmall` changes nothing, the counter included; `PivApplet` is no longer `Copy`, so the counter is not
snapshotted by accident, and its `Debug` omits the PIN.

Where this design and the standard differed, the standard is followed: V1 answered `6D 00` to `C0`, which Part 2 uses
(§3.1.2 footnote 5), and V2 answers it; the VERIFY syntax lists CLA `10`, which this applet refuses with `68 84`
because it has no OCC. CHANGE REFERENCE DATA and RESET
RETRY COUNTER were not in V2; they are section 4.5.

### 4.2 V3: keys, GENERAL AUTHENTICATE, GENERATE

| Case | Behaviour | Source |
|---|---|---|
| GENERAL AUTHENTICATE `00 87 alg key`, `7C { 82 00, 81 x }` | RSA: `x` as long as the modulus, the private operation (signature, authentication, key transport). ECDSA: `x` a hash, never with a key management key | Part 2 §3.2.4, Appendix A.4, A.5.1 |
| the same with `85 point` | ECDH, `9D` and retired keys only | Part 2 §3.2.4, Appendix A.5.2 |
| access | `9E` always; `9A`, `9D`, `82` to `95` after VERIFY; `9C` needs a VERIFY with no command between but chain links | Part 1 §3.2.1, §5.1 Table 5 |
| CLA `10` links | collected (512 bytes at most); another INS, P1 or P2, any other command or a reset drops them; a link with no data is `6A 80` (crate choice: it could keep a chain and a VERIFY alive for ever) | Part 2 §3.2.4; ISO/IEC 7816-4:2005 §5.1.1.1 |
| GENERATE `00 47 00 key`, `AC { 80 mechanism }` | `7F49` with `86`, or `81` and `82`; needs the administrator's status (section 4.4) | Part 2 §3.3.2 |

With RSA the `81` request on `9E` is the raw private operation, without the PIN: the applet cannot tell a challenge
to sign from a block encrypted to the `9E` public key. No source read forbids this. The "Exponentiation SHALL NOT"
sentence of Part 2 §3.2.4 is about the object `85` (Table 7), and the same `81` request is how `9E` authenticates the
card (SP 800-85A-4 App. C.2.4.1). Keeping `9E` to signatures is left to the key's assignment (Part 2 §3.2.4) and its
certificate's key usage (SP 800-85B §7.4.1), neither of which this applet can enforce.

The `7C` and `AC` templates may be surrounded by padding bytes `00` or `FF` and may hold none (ISO/IEC 7816-4:2005
§5.2.2.1). An ECDSA signature is at most 72 bytes (P-256) or 104 (P-384). Buffers that held a result are zeroed, best
effort only: `core::hint::black_box` is a hint, and this crate has no `unsafe` and no dependency for more.

Also not built: secure messaging key establishment with `04`, the witness and
challenge requests of Table 7 for any key but `9B`, `public` (no command of this crate reads a public key without generating it). The words
chosen where the standard names none are the `[open]` rows of the ROADMAP.

### 4.3 Logical channels and MANAGE CHANNEL

SP 800-73-5 Part 2 says nothing of logical channels; everything here is ISO/IEC 7816-4:2005 (§5.1.1, §5.1.1.2,
§7.1.1, §7.1.2) or, where that is silent, a choice with an `[open]` row in the ROADMAP. The card has channels 0 to 19.
The table of open channels, MANAGE CHANNEL and the capability bits are not PIV's and are in `apdu-core`
(`CardChannels<T, N>`, where `T` is what an application keeps per channel).

| Per channel | For the whole card |
|---|---|
| open or not; PIV selected or not; the PIN and administrator security statuses | the PIN retry counter; one unfinished chain and one pending response, each tagged with its channel; "the last command was a successful VERIFY" (with its channel) |

A channel is opened by a completed SELECT that names it or by MANAGE CHANNEL. A new channel starts with no security
status; one opened from a non-basic channel takes that channel's selection (§7.1.2), one opened from the basic channel
has nothing selected, as this card has after a reset. A command other than SELECT on a channel that is not open, and
whose class and instruction the card accepts, is `68 81`. A host is told of the channels by the third software function table (`CHANNEL_CAPABILITY_BITS`), which whoever
writes the Answer-to-Reset puts in the historical bytes.

### 4.4 Administrator authentication and PUT DATA

The first V3 design left this out as an owner decision between a symmetric operation and a challenge source on the
backend, or a personalisation entry point. The first is what is built here.

`9B` has the two protocols of Part 2 Appendix A.1 (challenge, answer) and A.2 (mutual, with a witness). The applet
draws bytes from `KeyBackend::random`, uses `encrypt_block` or `decrypt_block` for one block, compares without an
early exit, and keeps the drawn value for one answer: the next command but GET RESPONSE and chain links. The status
is FALSE from the request until a right answer (§2.4.2), per logical channel.

The second mutual command is taken with the empty `82` of Table 23 or without it. The `7C` length the table prints
covers `80` and `81` only, and the clients read (yubico-piv-tool, OpenSC, yubikey-manager, piv-go) send no `82`.

PUT DATA writes to an `ObjectStore` the caller supplies (`with_store`, `NoStore` by default):

```rust
pub trait ObjectStore {
    fn get(&self, object: DataObject) -> Option<&[u8]>;
    fn staging(&mut self) -> &mut [u8];
    fn commit(&mut self, object: DataObject, value: Range<usize>) -> Result<(), StoreError>;
}
```

The applet allocates nothing and its own chain buffer is 512 bytes, so the store lends the room for the data field.
Nothing changes until `commit`, so an interrupted chain has no effect. The words chosen where the text names none are
`[open]` rows of the ROADMAP.

### 4.5 CHANGE REFERENCE DATA and RESET RETRY COUNTER

The PIN Unblocking Key (PUK, key reference `81`) is configuration: `with_puk(puk, retries)`, 8 bytes of any value
(Part 2 §2.4.3), retry value 1 to 15. Both commands take 16 data bytes, two 8-byte values, and return only a status
word.

| Case | Behaviour | Source |
|---|---|---|
| CHANGE REFERENCE DATA `00 24 00 80` or `81`, current value right, new one well formed | the reference data is replaced, its counter is the retry value again, and for `80` the PIN status is TRUE; `90 00` | Part 2 §3.2.2 |
| the same, current value wrong, both well formed | `63 CX`, one retry of that reference spent; for `80` the status is FALSE | §3.2.2 |
| counter 0 | `69 83`, nothing compared or changed, whatever the data | §3.2.2 |
| not 16 bytes, or a PIN value (current or new) not in the §2.4.3 form | `6A 80`, nothing changed and nothing compared | §3.2.2, footnote 10. For a wrong current value with a bad new one `63 CX` is allowed too |
| `00`, or any other key reference, or one not configured | `6A 88` | §3.2.2; the Global PIN is not built |
| RESET RETRY COUNTER `00 2C 00 80`, PUK right, new PIN well formed | the PIN is replaced, its counter and the PUK's are their retry values; the PIN status is left as it is | Part 2 §3.2.3 (restoring the PUK counter is a MAY) |
| the same, PUK wrong | `63 CX` with the PUK retries left, one spent; the PIN status is FALSE; the PIN and its counter are unchanged | §3.2.3 |
| PUK counter 0 | `69 83` | §3.2.3 |
| not 16 bytes, or a new PIN out of form | `6A 80`, nothing changed, the PUK not compared | §3.2.3, footnote 12 |
| P2 not `80` | `6A 88` | §3.2.3 |
| a PIN and no PUK | `6A 81` | **open** |
| P1 not `00`; not selected | `6A 86`; `6A 81` | **open**: neither is in the tables (Part 1 Table 7) |
| CLA `10`; secure messaging | `6E 00`; `68 82` | §3 Table 2 footnote 3 (chaining only for OCC); §4.2.7 |

**The security condition is the value in the command.** No earlier VERIFY is asked for. Part 2 §3 Table 2 prints "PIN
or OCC" for CHANGE REFERENCE DATA; §3.2.2 states no such precondition and compares the current value itself, and
FIPS 201-3 §2.9.3 says cardholders may change the PIN "at any time by providing the current PIN and the new PIN
values". This is a reading, marked **open**.

Choices: a changed PIN does not count as the VERIFY a "PIN Always" key asks for; a change sets the status of its own
logical channel and leaves the others; the status of `81`, which §3.2.2 sets to TRUE and §2.4.2 calls an application
status, is not held, since no rule of this card reads it; there is no limit on the number of unblocks ("Issuer
Specific" in Part 1 Table 4). The contactless rules of §3.2.2 are not built.

**State and persistence.** The PIN, the PUK and both counters live in the applet value. `pin_reference_data` (the PIN
without padding), `puk_reference_data`, `pin_retries_left` and `puk_retries_left` give them to the caller, and
`with_pin_retries_left` and `with_puk_retries_left` take them back. A caller that persists them has to keep all of
them before the response leaves: a new PIN kept without its counter, or the reverse, is a different card. The getters
return secrets.

The reference data is not part of the state `process` puts back after `BufferTooSmall`, so both commands ask for the
two bytes of the status word before they change anything. They are not chained, discard a pending response and an
unfinished chain like any command, and `reset` keeps what they set. Comparison is over all eight bytes with no early
exit (`black_box`, best effort). The new value is copied straight from the command over the old one; the applet keeps
no other copy. The caller's command buffer holds both values and is the caller's to wipe, and the applet does not
overwrite its reference data when it is dropped.

### 4.6 The Discovery Object

GET DATA with the tag list `5C 01 7E` answers the 20 bytes of `DISCOVERY_OBJECT` and `90 00`, with no VERIFY
(Part 1 §3.5 Table 2: "Always"). The response data field is the `7E` TLV itself (Part 2 §3.1.2): `7E 12`, then `4F 0B`
and the PIV Card Application AID, then `5F 2F 02` and the PIN Usage Policy (Part 1 §3.3.2). The AID and the policy
type are `piv-model`'s.

The policy is `40 00`. Bit 7 says the PIV Card Application PIN satisfies the access control rules; bits 6 (Global
PIN), 5 (OCC), 4 (VCI) and 3 (VCI without pairing code) are zero, none being built; with bit 6 zero the second byte is
RFU and `00`. So VERIFY of `00`, `96`, `97` and `98` stays `6A 88` (Part 2 §3.2.1).

**By configuration, not by default** (`with_discovery`). Part 1 §3.3.2 says "If implemented" and requires the object
only of a card with the VCI, the Global PIN or OCC. For this card it is optional, and the crate holds no object the
issuer did not ask for: the Security Object, which the issuer builds, covers the Discovery Object if it is there. This
is a choice, marked **open**. Two crate rules go with it: it is `6A 82` while no PIN is configured (bit 7 would be
false), and the bytes are the applet's, so a value given to `with_objects` or held by the store is ignored and PUT
DATA of `7E` stays `6A 81`. A host that finds no Discovery Object learns the same thing about the PIN from Part 2
§3.2.1.

The BIT Group Template `7F61` is not served. Part 1 §3.3.6 lets a card without OCC have one that contains no BITs,
but gives no encoding of it; SP 800-76-2 §5.5.1 Table 7 profiles two.

### 4.7 YubiKey compatibility, opt-in

`with_yubikey_compatibility(version)` is for Yubico's clients, which go beyond SP 800-73-5. It is off by default and
changes no security rule.

| What | Why |
|---|---|
| SELECT of `A0 00 00 03 08` | libykpiv, yubikey-manager and piv-go select PIV by these five bytes |
| GET VERSION `00 FD 00 00`, three bytes | the same three clients need it to connect. The version is the caller's: from 5.3.0 clients expect GET METADATA, below 5.7.0 two of them refuse to generate RSA 3072 |
| SELECT and GET DATA without Le answered with data | kept from before the standard behaviour was taken (ISO/IEC 7816-4:2005 §5.1), for a client that leaves Le out: in the runs by hand, those that select by the 5-byte AID did and OpenSC did not |
| GET RESPONSE without Le | yubikey-manager sends `00 C0 00 00` once it has switched to extended APDUs, so any answer over 256 bytes, a certificate among them, needs it |
| `AA` and `AB` in GENERATE | piv-go always sends both. Only values that say what is enforced are taken, so a caller is never told a stricter or looser policy was set |

From 5.3.0, OpenSC also sends GET METADATA between VERIFY and a `9C` signature, which clears the freshness `9C`
needs. At 5.2.4 its sequence has nothing in between. These clients take the `9B` key to be 3-key Triple DES below 5.3.

The client behaviour was read from their sources, and the clients were then run by hand (the results are in the
crate's `ROADMAP.md`). The GET RESPONSE without Le was not exercised: yubikey-manager sends it only to a card it
takes for a USB one, and it refused to connect to such a card on a reader that is not a YubiKey. The bytes are from
Yubico's pages, which are not a standard.

## 5. The `KeyBackend` seam

The applet holds no key and does no cryptography; it decides who may use a key, and the backend uses it.

```rust
pub trait KeyBackend {
    fn generate(&mut self, key: KeyRef, mechanism: MechanismId, public: &mut [u8]) -> Result<usize, KeyError>;
    fn sign(&mut self, key: KeyRef, algorithm: AlgorithmId, input: &[u8], out: &mut [u8]) -> Result<usize, KeyError>;
    fn agree(&mut self, key: KeyRef, algorithm: AlgorithmId, peer: &[u8], out: &mut [u8]) -> Result<usize, KeyError>;
}
```

Three more, for `9B`, have a default that answers `KeyError::Unsupported`, so a backend without an administration
key need not name them: `random`, `encrypt_block`, `decrypt_block`.

It departs from the sketch of the research note in four places: the outputs fill a caller's slice (the sketch left
this undecided); `sign` and `agree` take the algorithm of P1, so the backend can refuse a key of another one; the error
is the enum `KeyError` rather than an associated type, because the applet has to turn it into a status word; and
`public` is left out, having no caller. `NoKeys` is the backend of an applet given none.

* PIN verification stays in the applet; whether the PIN also derives something the backend needs is the open question
  V4. `sign` takes no authorisation parameter for that reason.
* No crypto dependency: a software backend would live outside `piv-applet` (decision V3, open). The test backends are
  mocks.

## 6. Sources: read and not read

Read through the `primarysource` MCP server (`nist_*`, `iso_*`, `itu_*`), first on 2026-12-15 and again, where listed
with that date, on 2026-12-25:

* SP 800-73-5 Part 2: §3 (Table 2), §3.1.1, §3.1.2, §3.2.4, §3.3.2, §4.2.7; the response-table words of §3.2.1,
  §3.2.2, §3.2.3 and §3.3.1 through the `nist_search` snippets and the existing `piv-model` tables. On 2026-12-25:
  §2.3, §2.3.1, §2.5, §3.1.1, §3.1.2 (to the end of its response table), §3.2.4 and Appendix A. Appendix A holds no SELECT trace and no plaintext GET DATA trace; Table 25 (A.6) has one
  GET DATA under secure messaging (`0C CB 3F FF`, tag list `5C 03 5F C1 05` encrypted).
* SP 800-73-5 Part 1: §2.2 (the AID), and on 2026-12-25 also §3.3.2 (Discovery), §4.1.1 and §5.6 (Table 7).
* ISO/IEC 7816-3:2006 §12.2.1 (Table 14: `6700`, `6CXY`, `6D00`).
* ISO/IEC 7816-4:2005 (`iso:7816-4@2005`): §5.1.3 (Tables 5 and 6): `6E00` "Class not supported", `6D00`, `6700`
  "Wrong length; no further indication", `6CXX` "Wrong Le field" (the process is aborted; SW2 is the exact length) and
  `6882` "Secure messaging not supported". On 2026-12-25 also §5.1.1.1 (chaining, `6884`), §5.2.2.2 (BER-TLV lengths),
  §5.2.4 (tag allocation, template `79`), §7.1 and §7.1.1 (SELECT), §7.4.2 (GET DATA), §8.2.1.2 (AID) and §8.2.2
  (application selection). No word for "no application selected" was found in them. The 2020 edition, which SP 800-73-5
  Part 1 names in its references, is not in the corpus and was not read.
* ITU-T X.690 (02/2021) §8.1.3.3 to §8.1.3.5 and §10.1, on 2026-12-25: `81 L` is the long form for 128 to 255. Erratum 1
  is a separate text and was not applied. SP 800-73-5 names ISO/IEC 8825-1:2002 and 2015; neither was read. A
  certificate object over 255 bytes needs `82 HH LL`; not built.
* For V2, on 2026-12-25: SP 800-73-5 Part 2 §2.4, §2.5, §3 (Table 2), §3.2.1 to §3.2.1.3, §4.2.6, Appendix A.4.1 and
  the VERIFY retry query of A.6; Part 1 §3.3.2, §3.5 (Table 2, extracted with its rows split; the rules are taken
  from `piv-model`), §5.1 and §5.6; ISO/IEC 7816-4:2005 §5.1.1.1, §5.1.3 and §7.6.1; ISO/IEC 7816-3:2006 §12.2.1.
* For V3, on 2026-12-25: SP 800-73-5 Part 2 §2.4, §3 (Table 2), §3.2.4, §3.3.2, Appendix A.1 to A.5; Part 1 §3.1.3,
  §3.1.4, §3.2.1, §3.2.2, §5.1 to §5.3; SP 800-78-5 §3.1; ISO/IEC 7816-4:2005 §5.1.1.1, §5.1.3, §5.2.2.1.
* For section 4.4: SP 800-73-5 Part 2 §2.4.1 to §2.4.3, §3 (Table 2), §3.2.4, §3.3.1, Appendix A.1 and A.2; SP 800-78-5
  §3.1, §6.1 to §6.3 and Table 7; SP 800-38B Appendix B through a `nist_search` snippet.
* For section 4.5, on 2026-12-27: SP 800-73-5 Part 2 §2.4.2, §2.4.3, §3 (Table 2), §3.2.1, §3.2.2, §3.2.3; Part 1
  §5.1 (Table 4); FIPS 201-3 §2.9.2 and §2.9.3. Table 2 and Table 4 were read from the PDF text (`pdftotext`, raw and
  layout) of the corpus copies as well as through the tools.
* For section 4.6, on 2026-12-27: SP 800-73-5 Part 1 §3.3.2 (with Table 1, whose check marks did not extract; the
  values are `piv-model`'s), §3.3.6, §3.5 (Table 2); Part 2 §3.1.2, §3.2.1, §3.3.1; SP 800-76-2 §5.5.1 (Table 7). Part 1
  cites SP 800-76 by name; the copy read is SP 800-76-2.
* Not read: the rest of SP 800-76 (the CHUID signature).
* The response tables of Part 2 §3.1.2 and §3.2.4 were first extracted with their SW1 and SW2 cells shifted between
  rows; the order was recovered by reading order, as `docs/design/piv-model.md` §0 warns (§3.2.4 read cleanly since).
  No page image was viewed.

## 7. Owner decisions V1 to V6 (from the research note): all open

None of them is needed by V1. The note's own list, recorded here so that the design does not decide them silently:

* **V1** which design: software PIV applet + TPM keys + virtual reader (design b), or a Microsoft virtual smart card
  as an interoperability target. `piv-applet` assumes (b) only in that it is a software PIV card.
* **V2** where the applet lives: a crate in this workspace (what this change does, as the note recommends) or a
  repository of its own.
* **V3** where a TPM adapter lives, and whether a software `KeyBackend` may bring a crypto dependency into a
  workspace whose crates take none.
* **V4** whether the PIV PIN gates a TPM authorisation value, and whether a TPM's own lockout backs the `63 Cx`
  retry counter. Needs TCG sources; nothing in `piv-applet` depends on the answer yet.
* **V5** which route makes the OS see the reader: a driver, USB/IP, or RDP smart-card redirection (`rdpkit`).
* **V6** importing the TCG documents, which only unblocks `tpmkit`.

## 8. What this design does not settle

Persistence of objects, reference data and retry counters across power cycles (PUT DATA writes to the caller's store);
the Global PIN, OCC and pairing code; extended-length responses; secure messaging; the contactless
interface; the BIT Group Template; sharing a security status between logical channels. Each is a later row, not a gap in V1.
