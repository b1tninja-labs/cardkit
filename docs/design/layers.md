# Layering notes (read-only review of an earlier PIV prototype, `piv-card`, which is not part of this repository; 2026-11-13)

Sources (local text extractions of the PDFs): N2 = NIST SP 800-73-5 Part 2 (`sp800-73pt2-5.txt`) ; N1 = Part 1 (`sp800-73pt1-5.txt`) ; N3 = Part 3 (`sp800-73pt3-5.txt`) ;
C = USB CCID 1.1 (`usb-ccid-1-1.txt`) ; I = ICCD 1.0 (`smart-card-iccd-version-10.txt`). All line numbers are
lines of those pdftotext -layout files (not PDF pages). Code: A = crates/piv-card/src/apdu.rs, R = reader.rs, P = piv.rs.

This note is kept as written. The crate map has since moved on: ISO/IEC 7816-3 and 7816-4 have been read, `piv-data` was
built as `piv-model`, `piv-applet` (the card side) was added, `iccd-proto` became modules of `ccid-usb`, and `ccid-usb` also
drives TPDU-level readers (`T0Reader`, `T1Reader`). The PC/SC transport became the `pcsc` feature of `apdu-exchange` on 2026-12-29. For the current state read the
roadmaps and the root README.

## 1. Requirement vs code

| # | Requirement | Source (line range) | Code | Verdict |
|---|---|---|---|---|
| 1 | SELECT: CLA 00 INS A4 P1 04 P2 00 Lc=len(AID) AID Le 00; AID may be full or right-truncated; response is APT (tag 61) | N2 3.1.1, 663-760 (syntax 696-707); AID text N1 483-494 | P:12-14 (AID), P:51-53, A:68-79 encodes `00 A4 04 00 0B <11 bytes> 00` | Met for the command. APT (61/4F/79/AC) not decoded; right-truncated AID not offered |
| 2 | GET DATA: CLA 00 (0C = SM) INS CB P1 3F P2 FF Lc Data=`5C L tag` Le 00. Lc is 05 for every object except 7E (Lc 03) and 7F61 (Lc 04) | N2 3.1.2, 769-824 (syntax 776-782; fn6 at 813) | P:61-67 builds `00 CB 3F FF 05 5C 03 oid 00` | Met for 3-byte tags. Signature `&[u8;3]` makes 7E (Discovery, 1-byte tag) and 7F61 (2-byte tag) unbuildable |
| 3 | GET DATA response data is BER-TLV tag 53 wrapping the object | N2 769-824 | P:114-138 | Met (row 17 for the empty case) |
| 4 | Short Lc: 1 byte, data <= 255 | ISO 7816-4 (unavailable). Consistent with N2 Table 24 `Lc=FF` at 2480-2486 and SM chaining 2158-2165 (255-byte first fragment) | A:53-55, A:71-73 | Met, anchor is ISO. Part 2 never says "extended" (grep of pt1/pt2/pt3: no hit about extended length) |
| 5 | Short Le: 1 byte, 00 means 256 | N2 3.1.2 `Le '00'` 782; Table 24 comment "Le is 00 ... 256 bytes" 2496-2510; the 00=256 rule is ISO | A:36, A:40, A:75-77 | Met |
| 6 | Four cases (no Lc/Le, Le only, Lc only, both) | N2 examples 2425-2432, 2480-2510; CCID 7.3 cases at C:3702-3860 | A:68-79 omits Lc when data empty, appends Le if Some | Met for short |
| 7 | Extended length (Lc 3 bytes, Le 2/3 bytes) | Not in Part 1/2/3. CCID: extended APDU level C 665-669, dwFeatures 00040000h at C:960, dwMaxCCIDMessageLength 261+10..65544+10 at C:993-996, XfrBlock wLevelParameter 0000/0001/0002/0003/0010 at C:1586-1612, DataBlock bChainParameter C:2787-2802 | none: A:36 `le: Option<u8>`, A:53 cap 255, R:128 buffer 258 | Not met, and not required by Part 2 (card edge is short APDUs + chaining). A transport capability, not a PIV requirement. Byte layout is ISO 7816-4 5.3.2 (C:666 cites it): unverifiable here |
| 8 | SW1 SW2 follow data; SW1=61 means SW2 bytes remain; 9000 success | N2 GET DATA table ~790-792 ("61 xx ... SW2 encodes the number of response data bytes still available"); GA table ~1262; 2269 | A:99-106 split; A:110 status(); A:116 is_success only 9000 | Split met. No 61xx notion: `is_success()` is false for successful-with-more-data, so any object > 256 bytes breaks (certificate containers up to 1856+ bytes, N1 1995-2000, 2062-2070) |
| 9 | GET RESPONSE after 61xx: `00 C0 00 00 xx`, xx = SW2, repeat until 9000 | N2 fn5 810-811, fn13 1197-1198, A.4.1 Command 3 at 2591-2603 and 2714-2726, A.3 table 2521-2531 (`00 C0 00 00 08`), SM 2227-2236 (`00 C0 00 00 00` then `xx`). GET RESPONSE is an ISO command, not in Part 2 Table 2 | none; R:203-207 transmits once | NOT MET (largest functional gap) |
| 10 | CCID: at APDU level the reader performs GET RESPONSE itself (T=0 case 4) and the host sees data+SW; at TPDU level the host sends `CLA C0 00 00 Le` itself | C 3829-3860 (APDU; class byte from bClassGetResponse C:996-1010 and PC_to_RDR_T0APDU C:2019-2064), C 4125-4153 (TPDU, host sends it) | R uses PC/SC, so the CCID level is invisible | Consequence: the exchange layer must be level-aware or idempotent (a loop is a no-op if the reader already did it) |
| 11 | Wrong Le: card answers 6C xx, resend same command with Le = xx | NOT in Part 2 (no 6C status anywhere in its 3502 lines). CCID shows it as examples only: APDU level C 3721-3745 (reader handles), character level C 3346-3384 (host resends with P3=XX) | none | Not met; anchor is ISO 7816-4 (unavailable). CCID examples are evidence of behaviour, not a definition |
| 12 | Command chaining: CLA b5 (`10`) on every fragment except the last; intermediate fragments carry 255 bytes and get `90 00` with no data; last has CLA 00; Le only on the last | N2 Table 2 593-642 (per-command Yes/No); syntax 967 (VERIFY 00/10, SM 0C/1C), 1223 (GA), 1297 (PUT DATA), 1360 (GENERATE); GA rollback of interrupted chain 1213-1219; examples 2547-2590, 2675-2712, Table 24 2480-2510; SM `1C` 2158-2168; b3/b4 consistency 1989-1990 | none: A:31 `cla: u8` is opaque; no fragmenter, no helper for 0x10 | NOT MET. Needed for VERIFY/CHANGE REF DATA (only if OCC), GENERAL AUTHENTICATE, PUT DATA, GENERATE KEY PAIR. Not for SELECT, GET DATA, RESET RETRY. RSA-2048 GA data field is 0x106+ bytes so it needs chaining |
| 13 | Command chaining (CLA bit) is not T=1 I-block chaining. CCID TPDU level exposes T=1 chaining to the host; APDU level hides it | C 4243-4275 (T=1 chaining), C 586-680 | none | Layer boundary: keep the names distinct (`cla_chain` vs `t1_more`) |
| 14 | Status word table per command | SELECT 6A82, 9000 (N2 ~756-760); GET DATA 61xx, 6982, 6A82, 9000 (790-824); VERIFY 6300, 63Cx, 6982, 6983, 6A80, 6A81, 6A86, 6A88, 9000 (987-1000); GA 61xx, 6982, 6A80, 6A86, 9000 (~1262-1280); PUT DATA 6982, 6A81 (1330-1345); contactless-only commands 6A81 (630-640); SM errors 6882, 6982, 6987, 6988 (2244-2252) | A:86-91 raw sw1/sw2 only; no named cases, no 63Cx retry helper | Not met |
| 15 | Response buffer | N2 Table 24 response: 264 bytes then `61 08` (2497-2514) | R:128 `MAX_RESPONSE=258` | OK for one short APDU; a reader that chains for you, or an extended-level reader, overflows to `pcsc` insufficient-buffer, surfacing as `Error::Pcsc` |
| 16 | `Protocols::ANY` then transmit | PC/SC (unavailable) | R:193 | Cannot judge. T=0 vs T=1 is hidden from callers; GET RESPONSE duty differs (C 4098-4290) |
| 17 | Empty object = `53 00`; unused objects are zero-length | N1 1226-1227 ("created but not used SHALL be set to zero-length value"), N2 769-824 | P:116-117 zero TLVs -> None, P:123-125 no tag 70 -> None | Partly anchorable: `53 00` supported by N1:1226 + N2 3.1.2. P:117 (no tag 53 at all) is not stated anywhere |
| 18 | Cert compression flag | N1 2456-2466 (CertInfo 0x01 = GZIP, 0x00 none, other bits SHALL be 0; fn29 cites RFC 1951/1952); layout 70/71/72/FE at N1 1990-2002, 2062-2075 | P:126-136 (tag 71 first byte == 1) | Met, and now settled by N1; ROADMAP row 6 can cite SP 800-73pt1-5 Appendix A (heading at N1:1808), lines 2456-2466. P:129 ignores reserved bits; the spec says they SHALL be 0 |
| 19 | VERIFY P1 00/FF, P2 key ref, Lc 08, 63Cx retry | N2 3.2.1, 828-1000 | none | Not implemented (ROADMAP [open] agrees) |
| 20 | Object IDs 9A=5FC105, 9C=5FC10A, 9D=5FC10B, 9E=5FC101 | N1 Table 3 at 1261-1282 (pdftotext puts each tag one row below its name; unreliable as extracted) | P:17-23 | Agrees with my reading of the shifted table; confirm against PDF page 21 and N1 Table 5 (1396) for slot mapping |

Other findings
- Part 2 disagrees with itself: Table 2 says CHANGE REFERENCE DATA supports chaining when OCC is supported (N2 644-645, 1006) but its command syntax lists only CLA 00/0C (N2:1068), while VERIFY lists 00/10 and 0C/1C (N2:967). Check the PDF or errata before implementing.
- Part 2 has no mention of T=0, T=1, extended length, or 6Cxx; transport framing is ISO 7816-3/-4, CCID or PC/SC.
- `pcsc::Card` drop disposition and what WinSCard does for 61xx/6Cxx were not examined (pcsc crate and Microsoft docs not read).

## 2. Layered crate map (proposal; names are placeholders)

| Crate | Owns | Must not depend on | Anchor | Depends on |
|---|---|---|---|---|
| `apdu-core` | Command APDU encode/decode (cases 1-4, short + extended), response split, SW classification (61, 6C, 63Cx, 90), CLA chaining-bit helpers, chain fragmenter | USB, PC/SC, PIV, I/O, flate2 | ISO/IEC 7816-4 (unavailable). Provable parts: N2 Table 24 and A.4.1 are wire-exact test vectors (2480-2510, 2547-2603) | nothing (no_std + alloc possible) |
| `apdu-exchange` | `trait Transmit` (raw bytes in/out + capabilities: max cmd, max resp, extended, reader-does-GET-RESPONSE) and the procedure loop: send chain, follow 61xx with GET RESPONSE, retry 6Cxx; idempotent so it is safe over readers that already did it | USB, PC/SC, PIV | N2 section 3, Table 2, A.4.1 (chaining, GET RESPONSE); C 3.2, 7.3, 7.4 (who does what per exchange level) | apdu-core |
| `piv-data` | BER-TLV, PIV object tags/OIDs, container decode (53/70/71/72/FE), CertInfo, gzip inflate | any transport, any APDU type | SP 800-73-5 Part 1 (Table 3, Appendix A, 2456-2466); RFC 1951/1952 via flate2 | nothing (flate2 optional) |
| `piv-card` (existing) | PIV application commands (SELECT, GET DATA, VERIFY, GA, PUT DATA, GENERATE) as builders + interpreters, status -> error mapping, generic over `Transmit` | pcsc, usb stacks, ccid | SP 800-73-5 Part 2 section 3 and Appendix A | apdu-core, apdu-exchange, piv-data |
| `usb-descriptors` | Device/config/interface/endpoint descriptor parsing, class-specific blobs kept opaque, class 0Bh filter | CCID, any host USB stack | USB 2.0 spec ch. 9 (usb-20-specification.txt in the corpus; line ranges not checked) | nothing |
| `ccid-proto` | CCID 1.1 messages (PC_to_RDR_*, RDR_to_PC_*), bSlot/bSeq, status/error registers (6.2.6), functional descriptor decode (5.1, dwFeatures, exchange level), interrupt-IN messages | host USB stack, APDU semantics (payload is opaque), PIV | CCID Rev 1.1 5.1 (C 796-1030), 6.1-6.3 (C 1306-3300) | nothing (takes descriptor bytes) |
| `iccd-proto` (optional) | ICCD 1.0 control-transfer variants A/B (bInterfaceProtocol 01h/02h; CCID is 00h, C 760-775) | CCID bulk messages | ICCD 1.0, I 315-422 | nothing |
| `ccid-usb` | Direct-USB transport: open interface, bulk pump, time extension, extended-APDU chunking; implements `Transmit` | PIV | CCID 3.1, 6.1.4, 6.2.1 | ccid-proto, usb-descriptors, apdu-exchange, a `UsbBulk` trait (nusb/rusb adapter behind a feature) |
| `pcsc-transport` | `Transmit` over PC/SC (list, connect, transmit) | CCID, usb-descriptors | PC/SC Workgroup; built as the `pcsc` feature of apdu-exchange (2026-12-29) | apdu-exchange, pcsckit |

Direction: app -> piv-card -> {apdu-exchange -> apdu-core, piv-data}; app -> one of {pcsc-transport, ccid-usb}; both transports -> apdu-exchange. ccid-proto and usb-descriptors are leaves. PC/SC and direct CCID are interchangeable only behind `Transmit`. Level rule: ccid-usb accepts only APDU-level readers (dwFeatures 00020000h / 00040000h) at first and refuses TPDU/character-level ones, since those need a T=0/T=1 engine from ISO 7816-3 (unavailable); this keeps an unverifiable crate off the map.

## 3. Statements that cannot be verified from the available sources

| Statement | Why unverifiable | Source that settles it |
|---|---|---|
| Short APDU: Lc 1 byte (<=255), Le 1 byte, 00 means 256; cases 1-4 layout | ISO/IEC 7816-4 5.3.2 (CCID C:666 only cites it) | ISO/IEC 7816-4:2020 clause 5 |
| Extended APDU byte layout (`00 hi lo`) and limits | same | ISO/IEC 7816-4 5.3.2 |
| Status semantics 61xx, 6Cxx (resend with Le=xx), 63Cx | Part 2 gives 61xx per command, never 6Cxx; CCID has examples only | ISO/IEC 7816-4 status bytes clause; ISO/IEC 7816-3 for T=0 procedure bytes |
| GET RESPONSE = INS C0, ENVELOPE = INS C2 | N2 uses C0 in examples without defining it; C2 only in a CCID example (C 3861-3905) | ISO/IEC 7816-4 command clause |
| CLA b5 = chaining flag; CLA 0C/1C = SM | N2 shows it by example and uses it (1989-1990) without defining the class byte | ISO/IEC 7816-4 class byte clause |
| T=0/T=1 block framing, WTX, I-block chaining | CCID depicts them, defers to 7816-3 | ISO/IEC 7816-3 |
| What PC/SC does for 61xx/6Cxx/extended; effect of `Protocols::ANY`; transmit buffer limits | no PC/SC text | PC/SC Workgroup Part 3 + WinSCard docs, or a hardware trace |
| Which exchange level a reader declares; how a short-APDU reader returns the 264-byte RSA-2048 GA reply (N2 2497-2514) | per-device | dwFeatures dump + APDU trace |
| Name-to-tag mapping of PIV objects | pdftotext shifts the tag column (N1 1261-1282) | N1 PDF page 21 read visually |
| CHANGE REFERENCE DATA chaining (Table 2 vs syntax N2:1068) | document disagrees with itself | PDF / NIST errata |
| This card sends `71 01 01` and `53 00` with 9000 | observation (the standard supports both, rows 17-18) | the card |
| pcsc `Card` drop disposition | crate not read | pcsc crate source |

ROADMAP marking: add a status `[unread]` beside `[ok]`/`[open]`. Meaning: the named test exists, passes and fails when the behaviour is broken, but the Anchor cites a source nobody has read. The Anchor cell names the section and carries the literal text `(not in corpus)`; a final column `Settled by` names the document or trace that promotes the row to `[ok]`. Apply to rows 3 and 4 (7816-4) and the PC/SC row (keep `[open]` until hardware). Row 6 (gzip) can be promoted now by re-anchoring to SP 800-73pt1-5 Appendix A CertInfo (N1 2456-2466); row 5 can be re-anchored to N1:1226 plus N2 3.1.2, keeping the on-card observation as a second note. Never write a section number from memory in an Anchor.

## 4. Part 3 (client API)

Not a crate. N3 section 2 (297-312): Part 3 is optional and NPIVP conformance testing for it is discontinued; the API is C-style call/return with caller buffers (PIV_INSUFFICIENT_BUFFER, N3 587, 737, 832, 957) and opaque handles, which Rust replaces with slices and Result. Use it for: (a) naming of piv-card's public surface: pivConnect, pivDisconnect, pivSelectCardApplication, pivEstablishSecureMessaging, pivLogIntoCardApplication, pivLogoutOfCardApplication, pivGetData, pivPutData, pivCrypt, pivGenerateKeyPair, pivMiddlewareVersion (Table 1, N3 336-358); (b) an error taxonomy (PIV_SECURITY_CONDITIONS_NOT_SATISFIED, PIV_DATA_OBJECT_NOT_FOUND, PIV_AUTHENTICATION_FAILURE, PIV_INVALID_KEYREF_OR_ALGORITHM, PIV_CARD_READER_ERROR, PIV_SM_FAILED; N3 662-737, 818-832) that piv-card maps from status words; (c) evidence that the transport is pluggable: the connection description (7F21, tag 81 = PC/SC reader name, 85 = PKCS#11, 86 = CryptoAPI; N3 456-470), which supports the `Transmit` trait. Do not implement the version strings. Part 3 gives no status-word to return-code table, so that mapping is the project's own decision and should be labelled so.

## Not verified
ISO 7816-3/-4 and PC/SC were not available. The piv-card tests were not read or run; no cargo command was run. USB 2.0 chapter 9 line ranges were not checked. CCID and NIST text are layout extractions whose tables interleave columns, so field values were read from description text, not checked against the PDFs. Status tables in Part 2 (SELECT, GET DATA, GA) were read from garbled extraction; cell-to-row pairing was inferred.
