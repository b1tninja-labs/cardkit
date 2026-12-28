# piv-model: verification of piv-card's claims, and a specification of the crate

Read-only study, 2026-11-13. Nothing in the workspace was edited, staged or formatted; cargo was not run.

Sources, all NIST PDFs held as local `pdftotext -layout` extractions (line numbers are lines of those `.txt` files unless stated):
`sp800-73pt1-5.txt` (P1), `sp800-73pt2-5.txt` (P2), `sp800-78-5.txt` (78). All three are the July 2024 final (page headers).

## 0. Method and a warning about the extracted text

The `-layout` text is unreliable for tables: the two-column layout shifts cells between rows. I confirmed every table
below against a second extraction of the PDF (`pdftotext -raw`, which keeps content-stream order, so each column reads
top to bottom in row order), saved as scratch files outside the repository (`p1.rawmode.txt`,
`p2.rawmode.txt`, `p78.rawmode.txt`). Concrete example of the hazard: in the layout text of P1 Table 3 (lines 1261-1330)
the tag `'5FC107'` sits beside the row "Card Holder Unique Identifier", and `'5FC108'` is printed beside "X.509 Certificate
for Card Authentication" with M/O/C `C`. Both are wrong. The raw extraction, and the sentence at P1 line 1256 ("the CHUID
is identified ... by the three-byte identifier '5FC102'"), give CHUID = 5FC102, Card Authentication cert = 5FC101, and
M/O/C = M. Anyone transcribing from the `.txt` alone gets the 36-row object table wrong. The tables in section 2 were
rebuilt from the raw order and checked by counts (36 tags, 36 OIDs, 36 M/O/C cells).

The index headings of the extracted text for P1 and 78 are partly garbled (sections numbered "2.2, 3, 4, 5, 6, 7" appear between
unrelated headings). Section numbers below are the ones printed in the text, with the line where the heading sits.

---

## 1. Task 1: verification of the existing project's claims

Files read: `ROADMAP.md` (45 lines), `docs/standards.md` (28), `crates/piv-card/src/{lib,apdu,piv,reader}.rs`,
`crates/piv-card/tests/piv_objects.rs`. Verdicts: AGREES, DISAGREES, OVERSTATED (the quoted text is real but the
conclusion drawn is not in it), NOT IN STANDARD (as the project itself says), CANNOT CHECK.

| # | Claim (where) | Verdict | Where the standard says it |
|---|---|---|---|
| 1 | PIV AID is `A0 00 00 03 08 00 00 10 00 01 00` (ROADMAP row 1, `piv.rs` PIV_AID) | AGREES on the bytes. The ROADMAP anchor is wrong: the bytes are not in P2 | P1 §2.2, lines 478-494: full AID, plus the right-truncated 9-byte `A0 00 00 03 08 00 00 10 00` which SELECT may also use. P2 §3.1.1 (lines 663-692) only says "providing its application identifier (see Part 1, Sec. 2.2)". Second confirmation: Discovery Object tag 4F = `4F 0B A0 00 00 03 08 00 00 10 00 01 00`, P1 §3.3.2 lines 795-801 |
| 2 | SELECT is `00 A4 04 00 Lc AID 00` | AGREES | P2 §3.1.1 command syntax, lines 694-712: CLA 00, INS A4, P1 04, P2 00, Lc = length of AID, Le 00. Response is the application property template tag 61 (Tables 3-5, lines 722-757), which the crate does not parse |
| 3 | GET DATA wraps the object ID in tag `5C` (anchor §3.1.2) | AGREES | P2 §3.1.2, lines 769-825. CLA 00 (0C for secure messaging), INS CB, P1 3F, P2 FF, Le 00, data field is tag-list `5C` (Table 6, line 788). Lc is `05` for every object except Discovery 7E (`03`) and BIT group 7F61 (`04`), footnote 6 lines 813-814. Response is BER-TLV tag `53` wrapping the object value, except 7E and 7F61 which come back as their own tag (lines 790-804). The crate's APDU `00 CB 3F FF 05 5C 03 5F C1 01 00` matches |
| 4 | Short-form command data is at most 255 bytes (ISO 7816-4, "unverified copy") | AGREES with the project's own caveat: P2 has no sentence "255 bytes" as a rule. It is the ISO 7816-4 short Lc | P2 uses the limit implicitly: command chaining (CLA `10`) for VERIFY, CHANGE REFERENCE DATA, GENERAL AUTHENTICATE, PUT DATA, GENERATE (Table 2 lines 601-631, syntax at 967, 1223, 1297, 1360), and §4.2.4 lines 2158-2163 ("larger than 255 bytes ... the first APDU contains the first 255 bytes"). Gap in the crate, not in the claim: it has no chaining, and `Session::transmit` does not follow `61 xx` with GET RESPONSE (`00 C0 00 00 xx`), which P2 requires for large responses (§3.1.2 footnote 5, lines 810-811, and example A.4.1 Command 3, lines 2591-2606) |
| 5 | "Exponentiation SHALL NOT be allowed on keys 9A, 9C, and 9E" (§3.2.4) | The sentence AGREES, verbatim at P2 line 1257. The conclusion built on it is OVERSTATED (see 5b) | P2 §3.2.4, lines 1177-1287 |
| 5b | ROADMAP "Note on decipher" and standards.md: therefore "raw RSA decrypt is not available" on 9E, "the card cannot give the session-key decrypt" | OVERSTATED / not supported by that sentence | In P2 Table 7 (lines 1232-1250, raw extraction p.19) "Exponentiation" is the *name of tag `85`*: "A parameter used in ECDH key agreement protocol". The sentence bars the `85` ECDH operation on 9A/9C/9E. It does not name RSA, tag `80` or tag `81`. What does support "decrypt belongs on 9D": §3.2.4 lines 1194-1205 (key establishment, ECDH and RSA, SHALL use 9D and the retired keys 82-95), the RSA transport example A.5.1.1.1 (lines 2669-2730: `GENERAL AUTHENTICATE`, P1 07, P2 9D, data `7C{82 00, 81 L{C}}`), and SP 800-78 Table 1 (lines 419-437) which gives the 9E key only signature algorithms. So "do not build decipher against 9E" is a sound conclusion; "the standard forbids exponentiation, hence RSA decrypt, on 9E" is not what the text says, and the card's actual behaviour is the card's (the ROADMAP's own step 1 probe is the right way to settle it) |
| 6 | Key reference per slot: 9A PIV Authentication, 9C Digital Signature, 9D Key Management, 9E Card Authentication | AGREES | P1 Table 5 (lines 1396-1426; raw order confirms 04, 9A, 9B, 9C, 9D, 9E, 82-95) and SP 800-78 Table 8 (lines 680-699). 9B is the PIV Card Application Administration key and 04 the PIV Secure Messaging key. The slot-to-cert map the crate uses (`piv.rs` OBJ_* constants) is right, see row 7 |
| 7 | Object `5FC101` is the Card Authentication certificate (slot 9E); `5FC105` 9A, `5FC10A` 9C, `5FC10B` 9D | AGREES | P1 Table 3 (lines 1261-1330, raw order) and Table 8 (lines 1822-1942, whose row names carry the key reference: "Card Authentication (Key Reference '9E')" 5FC101, "PIV Authentication ('9A')" 5FC105, "Digital Signature ('9C')" 5FC10A, "Key Management ('9D')" 5FC10B). Card Authentication cert is Mandatory; Digital Signature and Key Management are Conditional (only if the cardholder has a government email account at issuance), P1 lines 514-517 and Table 2 |
| 8 | `5FC10B` is empty on the one card the prototype was tried on; 9D has no certificate | CANNOT CHECK (an observation about one card). Consistent with the standard | 5FC10B is the Key Management cert, Conditional (P1 §3.2.2 lines 762-781), so absent/empty is conformant |
| 9 | Certificate compression flag `71 01 01`; ROADMAP: "not located in Part 2, check Part 1" | AGREES, and located. Not in P2; it is in P1 | P1 Appendix A, after Table 40, lines 2456-2467. Tag `71` is "CertInfo", 1 byte, in every certificate object (Tables 11, 16, 17, 18, 21-40, and 43 for the Secure Messaging Certificate Signer). Bit layout (raw extraction confirms the order): `b8..b4 = RFU8..RFU4`, `b3 = IsX509`, `b2 = CompressionTypeLsb`, `b1 = CompressionTypeMsb`. b1 = 0 uncompressed, b1 = 1 GZIP (footnote 29: RFC 1951 and RFC 1952). `CompressionTypeLsb` and `IsX509` SHALL be 0 for PIV, so CertInfo SHALL be `0x00` (uncompressed) or `0x01` (GZIP). So `71 01 01` = tag 71, length 1, CertInfo 0x01 = gzip. RFC 1952 is current, Informational (rfclib info). Nit: the standard names the bit `Msb` although it is the least significant bit; trust the number, 0x01 |
| 10 | Empty objects read `53 00` with `90 00` | NOT IN STANDARD as a statement, as the ROADMAP says. Derivable for one case | P1 §4.1.1 lines 1226-1227: "Before the card is issued, data objects that are created but not used SHALL be set to zero-length value", plus P2 §3.1.2 lines 800-804 (response is tag `53` containing the object value) gives `53 00`. Only the pre-issuance case is covered. An object that does not exist at all is `6A 82` "Data object not found" (P2 lines 806-824, P1 Table 7 line 1660). The crate's `parse_certificate_object` maps `53 00` and also an object with no tag 70 to `Ok(None)`: that second rule has no source |
| 11 | VERIFY: PIN supplied by the caller (ROADMAP row, §3.2.1) | AGREES | P2 §3.2.1 lines 828-999: INS 20, P1 00 or FF, P2 key reference (80 = PIV Card Application PIN), Lc 08. PIN encoding is §2.4.3 lines 532-559: 6 to 8 ASCII digits 0x30-0x39, padded with `FF` to 8 bytes; the pairing code is exactly 8 bytes; the PUK is 8 arbitrary bytes. P1 00 with no data returns retries left (`63 CX`) or `90 00` if no verification is needed (lines 879-881). Stale cross-reference in the standard: P2 line 978 says "See Part 1, Table 4a"; P1 has Table 4 (lines 1360-1390), no 4a |
| 12 | standards.md: key management 9D is the slot "assigned to decryption via key establishment" | AGREES | P2 §3.2.4 lines 1194-1205 |
| 13 | gzip handling in `piv.rs`: `v.first() == Some(&1)` | Behaviour is right for conforming cards; weak for non-conforming | CertInfo is one byte whose other bits SHALL be 0 (row 9). A value with a reserved bit set is silently treated as uncompressed instead of rejected, and a CertInfo of length other than 1 is not checked. This is a design note for the future crate, not a standards disagreement |

Not found wrong: AID, GET DATA framing, slot map, object map, CertInfo, the 9A/9C/9E sentence (as a quotation).
Wrong or unsupported: (a) the ROADMAP anchor for the AID (should be P1 §2.2), (b) the inference from "Exponentiation"
to "no RSA decrypt on 9E" (row 5b), (c) `53 00` has no anchor in P2 (nearest is P1 §4.1.1), (d) CertInfo anchor should be
P1 Appendix A lines 2456-2467. Also: the crate does not implement GET RESPONSE (61 xx) or chaining, so a certificate
larger than one response (P1 recommends 1856 bytes, so likely) is only safe when the PC/SC stack hides T=0 chaining.

---

## 2. Task 2: specification of `piv-model`

### 2.1 Scope

A leaf crate: constants, enums, newtypes and `const` tables for the PIV data model of SP 800-73-5 Parts 1 and 2 and the
algorithm identifiers of SP 800-78-5. No I/O, no allocation required (`#![no_std]`, `#![forbid(unsafe_code)]`; an
optional `std` feature may add `Display`/`Error`), no APDU building, no TLV codec, no PC/SC, no gzip. `piv-card` would
depend on it and drop its hand-written constants (`PIV_AID`, `OBJ_*`).

In scope: the 36 data objects; key references and authentication-data references; the PIV AID; algorithm identifiers
and cryptographic mechanism identifiers with sizes and per-key permissions; status words and per-command sets; command
header bytes (CLA/INS/P1/P2) as constants; BER-TLV tags used in the command interface and inside the common objects;
the CertInfo byte; the PIN Usage Policy bits (small, and needed by VERIFY).

Out of scope (separate crates or later): the PIV secure messaging protocol (P2 §4: the steps, the KDF `OtherInfo`, CMAC, AES and
ECDH; its constants, the cipher suites and the CVC format are now in `secure_messaging`, see 2.9), client API
(Part 3, not read for this study; only its names are in the crate, see 2.9), biometric formats, the ASN.1 OID arcs as typed values (kept as `&'static str`), FIPS 201
policy (container capacities were out of scope here and are now built, see 2.9).

### 2.2 Data objects (P1 Tables 2, 3, 8; sections 3.1-3.3)

Source ranges: Table 2 lines 1100-1190 (container ID and read access), Table 3 lines 1261-1330 (OID, tag, M/O/C),
Table 8 lines 1822-1942 (tag, container ID, key reference in the name), object sections 3.1.1-3.3.8 lines 535-1042
(3.1.1 CCC 535-555; 3.1.2 CHUID 556-617; 3.1.3 PIV Auth cert 666-678; 3.1.4 Card Auth cert 679-695; 3.1.5 Fingerprints
696-700; 3.1.6 Facial image 701-709; 3.1.7 Security Object 710-743; 3.2.1 Digital Signature cert 750-761; 3.2.2 Key
Management cert 762-781; 3.3.1 Printed Info 787-794; 3.3.2 Discovery 795-891; 3.3.3 Key History 892-964; 3.3.4 Retired
certs 965-984; 3.3.5 Iris 985-990; 3.3.6 BIT group 991-1001; 3.3.7 SM Certificate Signer 1002-1035; 3.3.8 Pairing Code
1036-1042). Object counts: 7 mandatory, 2 conditional, 27 optional = 36 (P1 lines 503-526, 1231).

The "BER-TLV tag" is what GET DATA/PUT DATA carry in tag `5C`. The 2-byte "ContainerID" belongs to the data model (it is the
key the Security Object and CCC refer to); it never appears in a command APDU. Keep both fields; do not confuse them.

Read access: `Always`, `PIN`, `PIN or OCC` for contact; `VCI`, `VCI and PIN`, `VCI and (PIN or OCC)`, `Always` for
contactless (P1 Table 2 footnote 9, lines 1121-1123, defines VCI).

| Name | Tag | Container ID | OID suffix after `2.16.840.1.101.3.7.` | M/O/C | Contact | Contactless |
|---|---|---|---|---|---|---|
| Card Capability Container | 5FC107 | DB00 | 1.219.0 | M | Always | VCI |
| Card Holder Unique Identifier | 5FC102 | 3000 | 2.48.0 | M | Always | Always |
| X.509 Cert for PIV Authentication (9A) | 5FC105 | 0101 | 2.1.1 | M | Always | VCI |
| Cardholder Fingerprints | 5FC103 | 6010 | 2.96.16 | M | PIN | VCI and PIN |
| Security Object | 5FC106 | 9000 | 2.144.0 | M | Always | VCI |
| Cardholder Facial Image | 5FC108 | 6030 | 2.96.48 | M | PIN | VCI and PIN |
| X.509 Cert for Card Authentication (9E) | 5FC101 | 0500 | 2.5.0 | M | Always | Always |
| X.509 Cert for Digital Signature (9C) | 5FC10A | 0100 | 2.1.0 | C | Always | VCI |
| X.509 Cert for Key Management (9D) | 5FC10B | 0102 | 2.1.2 | C | Always | VCI |
| Printed Information | 5FC109 | 3001 | 2.48.1 | O | PIN or OCC | VCI and (PIN or OCC) |
| Discovery Object | 7E | 6050 | 2.96.80 | O | Always | Always |
| Key History Object | 5FC10C | 6060 | 2.96.96 | O | Always | VCI |
| Retired Key Mgmt cert n, n = 1..20 (key ref 0x81+n) | 5FC10C+n (5FC10D..5FC120) | 1000+n (1001..1014) | 2.16.n (16.1..16.20) | O | Always | VCI |
| Cardholder Iris Images | 5FC121 | 1015 | 2.16.21 | O | PIN | VCI and PIN |
| BIT Group Template | 7F61 | 1016 | 2.16.22 | O | Always | Always |
| Secure Messaging Certificate Signer | 5FC122 | 1017 | 2.16.23 | O | Always | Always |
| Pairing Code Reference Data Container | 5FC123 | 1018 | 2.16.24 | O | PIN or OCC | VCI and (PIN or OCC) |

Confidence notes on this table, in order of weakness:
- OID order for the last four rows follows the raw column order (P1 lines 1304-1330 layout; the raw extraction lists
  OIDs `2.16.840.1.101.3.7.2.16.12` .. `.16.24` after Retired 12..20 and then Iris, BIT, SMCS, Pairing). Retired n maps to
  `16.n` for n=1..20 and Iris/BIT/SMCS/Pairing to `16.21..16.24`. I derived that arithmetic from counts (13 OIDs for the
  13 names on that page); the standard does not print it as a rule. Treat these four OIDs as needing a PDF look.
- The CCC OID is `2.16.840.1.101.3.7.1.219.0` (arc `7.1`, others `7.2`) as extracted; the 219 = 0xDB matches container DB00.
- BIT Group Template read access `Always/Always` and Secure Messaging Certificate Signer `Always/Always` are as the raw
  extraction of Table 2 and Table 8 print them. An Iris row `PIN` is consistent between Tables 2 and 8.
- Table 19 (Discovery) prints "Max. Bytes 12" for the AID element, while §3.3.2 (line 801) shows `4F 0B`, an 11-byte
  value. The standard is internally inconsistent here; the crate should not encode a maximum from that table.

Request details tied to these objects (P2 §3.1.2 footnote 6): GET DATA Lc is 5 for a 3-byte tag, 3 for 7E, 4 for 7F61.
So `TagList` length = 2 + tag byte length.

### 2.3 Tags inside the common objects (P1 Appendix A, Tables 9-44; lines 1944-2512)

All values are single-byte tags except 5F2F, 7F60, 7F21 (2 bytes). Object tags inside a container "do not conform to BER-TLV
requirements" (P1 §4.1.1 lines 1222-1224, footnote 10): an inner tag like `0x30` or `0xBC` is used as a literal, so a generic
BER tag parser will misread some of them. A decoder in `piv-card` must treat inner tags as opaque bytes per object.
On the wire a GET DATA response for these objects is `53 L { inner TLVs in the order listed }` (P1 line 1813: cards SHALL
return all elements in the listed order; no partial reads, lines 1812-1813).

| Object (table, lines) | Inner tags |
|---|---|
| Certificate objects: 9A (T11, 1994-2003), 9C (T16, 2063-2073), 9D (T17, 2075-2100), 9E (T18, 2102-2114), Retired 1-20 (T21-40, 2134-2454) | `70` certificate (Variable, recommended 1856 bytes, may be larger), `71` CertInfo (1 byte), `72` MSCUID (Optional; only retired certs, historic), `FE` error detection code (length 0) |
| CertInfo byte (lines 2456-2467) | `0x00` uncompressed, `0x01` GZIP; b1 = gzip, b2 and b3 SHALL be 0, b8..b4 RFU |
| CCC (T9, 1948-1965) | F0 Card Identifier (0 or 21), F1 CC version (0 or 1), F2 grammar version (0 or 1), F3 Applications CardURL (128), F4 PKCS#15 (0 or 1), F5 Registered Data Model number (1), F6 ACR Table (0 or 17), F7 Card APDUs (0), FA Redirection Tag (0), FB Capability Tuples (0), FC Status Tuples (0), FD Next CCC (0), FE EDC (0). Data model number 0x10 (line 543) |
| CHUID (T10, 1974-1992) | 30 FASC-N (25), 34 GUID (16), 35 Expiration Date YYYYMMDD (8), 36 Cardholder UUID optional (16), 3E Issuer Asymmetric Signature (variable), FE EDC |
| Fingerprints (T12) / Facial image (T14) / Iris (T41) | BC image data (variable, signature block inside), FE |
| Security Object (T13) | BA Mapping of DG to ContainerID, BB Security Object, FE |
| Printed Information (T15) | 01 Name, 02 Employee Affiliation, 04 Expiration date (YYYYMMMDD), 05 Agency Card Serial Number, 06 Issuer Identification, 07 Org Affiliation line 1 (opt), 08 line 2 (opt), FE |
| Discovery (T19, §3.3.2, 795-891) | object tag `7E` containing `4F` AID (`4F 0B` + 11 bytes) and `5F2F` PIN Usage Policy (2 bytes). First byte bits: b7 PIV Card Application PIN satisfies ACRs (set to 1), b6 Global PIN, b5 OCC, b4 VCI implemented, b3 = 0 pairing code required for VCI / 1 not required; b8, b2, b1 SHALL be 0 (lines 806-822). Not wrapped in `53` |
| Key History (T20) | C1 keysWithOnCardCerts, C2 keysWithOffCardCerts, F3 offCardCertURL (conditional, rule in footnote 25 lines 2153-2155), FE |
| BIT Group Template (T42) | object tag `7F61` (not wrapped in 53): 02 number of fingers, 7F60 BIT first finger, 7F60 BIT second finger (optional) |
| SM Certificate Signer (T43, 2492-2504) | 70 content-signing cert, 71 CertInfo (describes the 70 cert), 7F21 Intermediate CVC (conditional, uncompressed), FE |
| Pairing Code (T44, 2506-2512) | 99 pairing code, 8 ASCII digits (§5.1.3 lines 1484-1493), FE |

Command-interface tags (not inside objects):

| Tag | Meaning | Where |
|---|---|---|
| 5C | tag list in GET DATA and PUT DATA | P2 Table 6 line 788, Table 10 line 1331 |
| 53 | data object wrapper in responses and in PUT DATA | P2 lines 800-804, 1334 |
| 61 | application property template (SELECT response) with 4F AID, 79 coexistent tag allocation authority template (contains 4F), 50 label (O), 5F50 URL (O), AC algorithms (C, repeated 80 + 06) | P2 Tables 3-5, lines 722-757. Tag 80 = algorithm identifier, 06 = object identifier whose value is 00 |
| 7C | dynamic authentication template in GENERAL AUTHENTICATE: 80 Witness, 81 Challenge, 82 Response, 85 Exponentiation (ECDH parameter) | P2 Table 7, lines 1232-1250 |
| AC | control reference template in GENERATE: 80 cryptographic mechanism identifier (M), 81 parameter (C) | P2 Table 11, lines 1368-1374 |
| 7F49 | public key template in GENERATE response: RSA 81 modulus, 82 public exponent; ECC 86 point = `04 || X || Y`, L = 65 (P-256) or 97 (P-384) | P2 Tables 12-13, lines 1385-1409 |

### 2.4 Key references and authentication references (P1 §5.1; 78 §6.1)

Reference byte rule (P1 lines 1431-1433): bits b8 and b5-b1 carry the value; b7 and b6 SHALL be 0; b8 = 0 means global
reference data, b8 = 1 application-specific.

Authentication data references (P1 Table 4, lines 1360-1390), used in VERIFY / CHANGE REFERENCE DATA / RESET RETRY P2:

| Ref | Type | Entity | Contact | Contactless | Retry |
|---|---|---|---|---|---|
| 00 | Global PIN | Cardholder | Always | VCI | 10 or lower |
| 80 | PIV Card Application PIN | Cardholder | Always | VCI | 10 or lower |
| 81 | PIN Unblocking Key (PUK) | PIV Card Application Administrator | Always | Never | issuer specific |
| 96 | Primary Finger OCC | Cardholder | Always | SM | 10 or lower |
| 97 | Secondary Finger OCC | Cardholder | Always | SM | 10 or lower |
| 98 | Pairing Code | Cardholder | Always (footnote 11: no purpose over contact) | SM | no counter (P2 footnote 7, line 917) |

Resolved after this study: the retry counter and number of unblocks cells of Table 4 were read from the raw extraction, where
the rows of `96`, `97` and `98` are contiguous (the layout extraction shifts them), and are built as `AuthRef::retry_limit()`
(`RetryLimit`) and `AuthRef::unblocks()` (`Unblocks`). Retry counter: "10 or lower" for `00`, `80`, `96`, `97`; "Issuer
Specific" for `81` and `98`. Number of unblocks: "Platform Specific" for `00`, "Issuer Specific" for the others. The
"no counter" entry for `98` in the table above is Part 2 §3.2.1 footnote 7; Table 4 itself prints "Issuer Specific" there. The
crate returns what Table 4 prints from `retry_limit()` and, beside it, `has_retry_counter()` returns what the footnote says
(`false` for `98`). Settled as far as the text allows: the footnote is the more specific statement, and Part 2 §3.2.1.3
agrees with it (a wrong pairing code gets `63 00`, never `63 CX`), but both statements are normative text and the standard
does not say which governs, so both are exposed (ROADMAP row for `auth_reference_retry_and_unblock_cells`).

The Contactless column of the same table is the access condition (VCI, SM, Never) and was never ambiguous. The separate
"Contactless Interface" column of Part 2 Table 2 (which commands work contactless) is `Command::contactless()`
(`ContactlessUse`), built from the table and its Notes 1 and 2.

Key references (P1 Table 5 lines 1396-1426, raw order confirmed; 78 Table 8 lines 680-699):

| Ref | Key type | Contact use | Contactless use | Certificate object |
|---|---|---|---|---|
| 04 | PIV Secure Messaging key | Always | Always | none (SM CVC, P1 §5.1.2) |
| 9A | PIV Authentication key | PIN or OCC | VCI and (PIN or OCC) | 5FC105 |
| 9B | PIV Card Application Administration key | Always | Never | none |
| 9C | Digital Signature key | PIN Always or OCC Always (as printed; each use re-authenticated) | VCI and (PIN Always or OCC Always) | 5FC10A |
| 9D | Key Management key | PIN or OCC | VCI and (PIN or OCC) | 5FC10B |
| 9E | Card Authentication key (asymmetric mandatory; symmetric deprecated, same ref, footnote 12) | Always | Always | 5FC101 |
| 82..95 | Retired Key Management keys 1..20 | PIN or OCC | VCI and (PIN or OCC) | 5FC10D..5FC120 |

What each key is for (from the standard, not the table): 9A and 9E authenticate card to client (INTERNAL AUTHENTICATE),
9B authenticates the administrator (EXTERNAL / MUTUAL), 9C signs, 9D and 82..95 do key establishment (RSA key transport or
ECDH), 04 establishes secure-messaging session keys with algorithm `27` or `2E` (P2 §3.2.4 lines 1183-1211).
GENERATE ASYMMETRIC KEY PAIR accepts P2 in {04, 9A, 9C, 9D, 9E} only (P2 line 1363). 9B is symmetric and cannot be generated.

### 2.5 Algorithm identifiers (78 Tables 1, 8, 9, 10; P1 Table 6)

78 Table 9 (lines 713-731), confirmed in raw order:

| ID | Algorithm | Key size | Notes |
|---|---|---|---|
| 00 | 3-key Triple DES, ECB | 192 bit key material | deprecated, to be removed |
| 03 | 3-key Triple DES, ECB | same | deprecated; two ids for the same algorithm, as printed |
| 05 | RSA 3072 | 384-byte modulus | exponent e, 65537 <= e <= 2^256 - 1 |
| 06 | RSA 1024 | 128-byte modulus | retired key management keys only (Table 10) |
| 07 | RSA 2048 | 256-byte modulus | not allowed after 2030 for 9A/9C/9D/9E |
| 08 | AES-128 ECB | 16 bytes | |
| 0A | AES-192 ECB | 24 bytes | |
| 0C | AES-256 ECB | 32 bytes | |
| 11 | ECC P-256 | point 65 bytes, coordinate 32 | |
| 14 | ECC P-384 | point 97 bytes, coordinate 48 | |
| 27 | Cipher Suite 2 (CS2): ECDH P-256 secure messaging | | key 04 only |
| 2E | Cipher Suite 7 (CS7): ECDH P-384 secure messaging | | key 04 only |

Byte sizes in the Key size column are arithmetic from the bit sizes except the 65 and 97 point lengths, which are printed in
P2 line 1408-1409. The standard says all other identifier values are reserved (line 706-707).

Per key (78 Table 10, lines 765-784, raw order). "Through 2030" / "After 2030":

| Key | Ref | Through 2030 | After 2030 |
|---|---|---|---|
| Secure Messaging | 04 | 27, 2E | 27, 2E |
| Retired Key Mgmt | 82..95 | 05, 06, 07, 11, 14 | 05, 06, 07, 11, 14 |
| PIV Authentication | 9A | 05, 07, 11, 14 | 05, 11, 14 |
| PIV Card Application Administration | 9B | 00, 03, 08, 0A, 0C | 08, 0A, 0C |
| Digital signature | 9C | 05, 07, 11, 14 | 05, 11, 14 |
| Key management | 9D | 05, 07, 11, 14 | 05, 11, 14 |
| Asymmetric Card Authentication | 9E | 05, 07, 11, 14 | 05, 11, 14 |
| Symmetric Card Authentication (deprecated) | 9E | 00, 03, 08, 0A, 0C | 08, 0A, 0C |

Cryptographic mechanism identifiers for GENERATE (P1 Table 6, lines 1525-1553): `05` RSA 3072 (optional public exponent,
big-endian, tag 81), `07` RSA 2048 (same), `11` P-256 (no parameter), `14` P-384 (no parameter). 06 and the symmetric ids cannot
be generated. RSA keys must use exponent 65537 (78 lines 439-441) while readers must accept any odd e in [65537, 2^256) (456-458).

The Table 1 row "Key management key" prints "RSA key transport (2048 or 3072 bits)" through 2030 and "RSA key transport 3072" after.

### 2.6 Status words (P1 Table 7 lines 1633-1664; per command in P2)

P1 Table 7 (raw order confirmed): `61 xx` success, xx bytes still available; `63 00` verification failed; `63 CX` verification
failed, X further retries or resets; `68 82` secure messaging not supported; `69 82` security status not satisfied; `69 83`
authentication method blocked; `69 87` expected SM data objects missing; `69 88` SM data objects incorrect; `6A 80`
incorrect parameter in command data field; `6A 81` function not supported; `6A 82` data object or application not found;
`6A 84` not enough memory; `6A 86` incorrect parameter in P1 or P2; `6A 88` referenced data or reference data not found;
`90 00` success.

Per command (the set each command may return; the meaning text varies slightly per command and is quoted in brackets
where it does):

| Command (INS) | Section, lines | Status words |
|---|---|---|
| SELECT (A4) | P2 §3.1.1, 663-768 (table at 764-767) | 6A82 [application not found], 9000 |
| GET DATA (CB) | §3.1.2, 769-825 | 61xx, 6982, 6A82 [data object not found], 9000 |
| VERIFY (20) | §3.2.1, 828-999 (table 989-998) | 6300, 63CX, 6982, 6983, 6A80, 6A81, 6A86 [incorrect P1], 6A88 [key reference not found], 9000 |
| CHANGE REFERENCE DATA (24) | §3.2.2, 1000-1102 (table 1086-1101) | 63CX [change failed], 6982, 6983 [change blocked], 6A80, 6A81, 6A88, 9000 |
| RESET RETRY COUNTER (2C) | §3.2.3, 1103-1176 (table 1163-1175) | 63CX [reset failed, X further resets], 6983 [reset blocked], 6A80, 6A81, 6A88, 9000 |
| GENERAL AUTHENTICATE (87) | §3.2.4, 1177-1287 (table 1275-1286) | 61xx, 6982, 6A80, 6A86, 9000 |
| PUT DATA (DB) | §3.3.1, 1290-1349 (table 1340-1348) | 6982, 6A81, 6A84, 9000 |
| GENERATE ASYMMETRIC KEY PAIR (47) | §3.3.2, 1350-1434 (table 1411-1429) | 61xx, 6982, 6A80 [e.g. unrecognized mechanism], 6A81, 6A86 [P2: mechanism differs from the existing key's], 9000 |
| Key establishment GA (87, secure messaging) | §4.1.8, 1936-1969 | 61xx, 6A80, 6A86, 9000 |
| Secure messaging overall | §4.2.7, 2242-2254 | 6882, 6982, 6987, 6988, else 9000 |
| Any command not allowed on contactless | Table 2 note, lines 633-638 | 6A81 (or e.g. 6982 for card management) |

Notes with consequences for the model: `63 CX` is a family (X = 0..F), model it as `RetriesLeft(u8)`, not as sixteen
constants. `6A 82` means "application not found" after SELECT and "object not found" after GET DATA. Table 7 is a
superset of every per-command list; the per-command lists are what a client should treat as "defined" for that command.
VERIFY with no data (P1 00 and Lc absent) is how retries are read back (lines 879-881). The RESET RETRY table in the layout
text is garbled; the order printed (63CX, 6983, 6A80, 6A81, 6A88, 9000) was matched to the meanings in sequence, and the 6983
meaning is "Reset operation blocked" (§3.2.3 text lines 1118-1120 agree).

### 2.7 Command headers (P2 §3.1-3.3)

| Command | CLA | INS | P1 | P2 | Lc | Le |
|---|---|---|---|---|---|---|
| SELECT | 00 | A4 | 04 | 00 | AID length (11 full, 9 truncated) | 00 |
| GET DATA | 00 / 0C (SM) | CB | 3F | FF | 05, or 03 for 7E, 04 for 7F61 | 00 |
| VERIFY | 00 / 10 chaining / 0C, 1C SM | 20 | 00 or FF | key ref (Table 4) | absent, or 08 (PIN, Global PIN, pairing code), or 3N (OCC) | absent |
| CHANGE REFERENCE DATA | 00 / 0C | 24 | 00 | 00, 80 or 81 | 10 (two 8-byte values) | absent |
| RESET RETRY COUNTER | 00 | 2C | 00 | 80 | 10 (PUK 8 bytes, new PIN 8 bytes) | absent |
| GENERAL AUTHENTICATE | 00 / 10 chaining / 0C, 1C SM | 87 | algorithm id | key ref | length | absent or 00 |
| PUT DATA | 00 / 10 | DB | 3F | FF | length | absent |
| GENERATE ASYMMETRIC KEY PAIR | 00 / 10 | 47 | 00 | 04, 9A, 9C, 9D, 9E | length | 00 |
| GET RESPONSE (ISO, not defined in P2 body; used in Appendix A) | 00 | C0 | 00 | 00 | none | xx from `61 xx` |

Sources: SELECT 694-712, GET DATA 774-782, VERIFY 965-985, CHANGE 1066-1076, RESET 1149-1159, GA 1221-1230, PUT DATA 1295-1303,
GENERATE 1358-1366, GET RESPONSE 2591-2601. For GET DATA the SM variants are CLA 0C. VERIFY P1 other than 00/FF returns 6A86
(line 873-874).

### 2.8 Rust API sketch (types and signatures only)

```rust
#![no_std]
#![forbid(unsafe_code)]
// crate piv-model; everything is Copy, const-constructible, and has no allocation.

// ---- identifiers -------------------------------------------------------
pub const PIV_RID: [u8; 5];            // A0 00 00 03 08           P1 §2.2
pub const PIV_AID: [u8; 11];           // full AID                 P1 §2.2
pub const PIV_AID_TRUNCATED: [u8; 9];  // right-truncated          P1 §2.2

/// A BER-TLV tag as it appears in tag `5C`: 1, 2 or 3 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ObjectTag { bytes: [u8; 3], len: u8 }
impl ObjectTag {
    pub const fn as_bytes(&self) -> &[u8];          // exactly `len` bytes
    pub const fn tag_list_lc(&self) -> u8;          // 2 + len: 5, 3 or 4
    pub const fn from_bytes(b: &[u8]) -> Option<Self>;
}

// ---- data objects ------------------------------------------------------
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum DataObject {
    CardCapability, Chuid, PivAuthCert, Fingerprints, SecurityObject, FacialImage,
    CardAuthCert, SignatureCert, KeyManagementCert, PrintedInfo, Discovery, KeyHistory,
    RetiredKeyManagementCert(RetiredSlot), IrisImages, BitGroupTemplate,
    SecureMessagingCertSigner, PairingCode,
}
pub const DATA_OBJECT_COUNT: usize = 36;
impl DataObject {
    pub const ALL: [DataObject; 36];
    pub const fn tag(self) -> ObjectTag;
    pub const fn from_tag(t: &[u8]) -> Option<Self>;
    pub const fn container_id(self) -> u16;              // data-model id, never on the wire
    pub const fn oid(self) -> &'static str;              // "2.16.840.1.101.3.7.2.48.0"
    pub const fn requirement(self) -> Requirement;       // Mandatory | Conditional | Optional
    pub const fn read_access(self) -> ReadAccess;
    pub const fn response_wrapper(self) -> ResponseWrapper; // Tag53 | OwnTag (7E, 7F61)
    pub const fn certificate_slot(self) -> Option<KeyRef>; // Some(9A) for PivAuthCert, ...
    pub const fn name(self) -> &'static str;
}
pub enum Requirement { Mandatory, Conditional, Optional }
pub struct ReadAccess { pub contact: Access, pub contactless: Access }
pub enum Access { Always, Pin, PinOrOcc, Vci, VciAndPin, VciAndPinOrOcc }
pub enum ResponseWrapper { Tag53, OwnTag }

/// 1..=20; maps to key ref 0x81+n, tag 5FC10C+n, container 0x1000+n.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct RetiredSlot(u8);
impl RetiredSlot {
    pub const fn new(n: u8) -> Option<Self>;
    pub const fn get(self) -> u8;
    pub const fn key_ref(self) -> KeyRef;
}

// ---- key and authentication references --------------------------------
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct KeyRef(u8);                     // asymmetric/symmetric key (P1 Table 5)
impl KeyRef {
    pub const SECURE_MESSAGING: KeyRef;    // 04
    pub const PIV_AUTH: KeyRef;            // 9A
    pub const ADMIN: KeyRef;               // 9B
    pub const SIGNATURE: KeyRef;           // 9C
    pub const KEY_MANAGEMENT: KeyRef;      // 9D
    pub const CARD_AUTH: KeyRef;           // 9E
    pub const fn new(v: u8) -> Option<Self>;           // accepts only Table 5 values
    pub const fn value(self) -> u8;
    pub const fn kind(self) -> KeyKind;
    pub const fn certificate(self) -> Option<DataObject>;
    pub const fn generatable(self) -> bool;            // 04, 9A, 9C, 9D, 9E (P2 line 1363)
    pub const fn security_condition(self) -> (Access, Access);
}
pub enum KeyKind { SecureMessaging, PivAuthentication, Administration, DigitalSignature,
                   KeyManagement, CardAuthentication, RetiredKeyManagement }

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct AuthRef(u8);                    // PIN-like data (P1 Table 4)
impl AuthRef {
    pub const GLOBAL_PIN: AuthRef;  // 00
    pub const PIN: AuthRef;         // 80
    pub const PUK: AuthRef;         // 81
    pub const OCC_PRIMARY: AuthRef; // 96
    pub const OCC_SECONDARY: AuthRef; // 97
    pub const PAIRING_CODE: AuthRef;  // 98
    pub const fn new(v: u8) -> Option<Self>;
}

// ---- algorithms (SP 800-78-5) -----------------------------------------
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
#[non_exhaustive]
pub enum AlgorithmId {
    TripleDesEcb00 = 0x00, TripleDesEcb03 = 0x03, Rsa3072 = 0x05, Rsa1024 = 0x06,
    Rsa2048 = 0x07, Aes128Ecb = 0x08, Aes192Ecb = 0x0A, Aes256Ecb = 0x0C,
    EccP256 = 0x11, EccP384 = 0x14, CipherSuite2 = 0x27, CipherSuite7 = 0x2E,
}
impl AlgorithmId {
    pub const fn from_byte(b: u8) -> Option<Self>;
    pub const fn byte(self) -> u8;
    pub const fn family(self) -> Family;                // Rsa | Ecc | Aes | TripleDes | SecureMessagingSuite
    pub const fn key_bits(self) -> Option<u16>;         // None for suites
    pub const fn rsa_modulus_len(self) -> Option<usize>;
    pub const fn ec_point_len(self) -> Option<usize>;   // 65 or 97
    pub const fn deprecated(self) -> bool;              // 00, 03
    pub const fn allowed_for(self, key: KeyRef, era: Era, symmetric: bool) -> bool; // Table 10
}
pub enum Era { Through2030, After2030 }

pub enum MechanismId { Rsa3072 = 0x05, Rsa2048 = 0x07, EccP256 = 0x11, EccP384 = 0x14 } // P1 Table 6
impl MechanismId { pub const fn algorithm(self) -> AlgorithmId; pub const fn takes_exponent(self) -> bool; }

// ---- status words ------------------------------------------------------
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct StatusWord(pub u16);
impl StatusWord {
    pub const OK: StatusWord;                      // 9000
    pub const MORE_DATA_BASE: u8;                  // 0x61
    pub const fn sw1(self) -> u8;  pub const fn sw2(self) -> u8;
    pub const fn kind(self) -> StatusKind;
    pub const fn more_available(self) -> Option<u8>;   // 61 xx
    pub const fn retries_left(self) -> Option<u8>;     // 63 Cx
}
pub enum StatusKind {
    Success, MoreData(u8), VerificationFailed, RetriesLeft(u8),
    SecureMessagingNotSupported, SecurityStatusNotSatisfied, AuthenticationMethodBlocked,
    SmDataObjectsMissing, SmDataObjectsIncorrect, IncorrectCommandData,
    FunctionNotSupported, NotFound /* 6A82 */, NotEnoughMemory,
    IncorrectP1P2, ReferencedDataNotFound, Other,
}
pub enum Command { Select, GetData, Verify, ChangeReferenceData, ResetRetryCounter,
                   GeneralAuthenticate, PutData, GenerateKeyPair, KeyEstablishment }
impl Command {
    pub const fn ins(self) -> u8;
    pub const fn defined_status(self) -> &'static [StatusKind];   // table in 2.6
    pub const fn allows(self, sw: StatusWord) -> bool;
}

// ---- tags --------------------------------------------------------------
pub mod tag {
    pub const DATA_WRAPPER: u8 = 0x53;   pub const TAG_LIST: u8 = 0x5C;
    pub const APT: u8 = 0x61;            pub const CERT: u8 = 0x70;
    pub const CERT_INFO: u8 = 0x71;      pub const MSCUID: u8 = 0x72;
    pub const ERROR_DETECTION: u8 = 0xFE;
    pub const DYN_AUTH_TEMPLATE: u8 = 0x7C;
    pub const WITNESS: u8 = 0x80;        pub const CHALLENGE: u8 = 0x81;
    pub const RESPONSE: u8 = 0x82;       pub const EXPONENTIATION: u8 = 0x85;
    pub const KEYGEN_TEMPLATE: u8 = 0xAC; pub const PUBLIC_KEY_TEMPLATE: u16 = 0x7F49;
    // plus per-object modules: ccc, chuid, printed_info, discovery, key_history, bit, smcs, pairing
}

/// The CertInfo byte, tag 0x71 (P1 Appendix A lines 2456-2467).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CertInfo(u8);
impl CertInfo {
    pub const UNCOMPRESSED: CertInfo;  // 0x00
    pub const GZIP: CertInfo;          // 0x01
    pub const fn from_byte(b: u8) -> Result<Self, CertInfoError>; // rejects reserved bits and b2/b3
    pub const fn is_gzip(self) -> bool;
}
pub enum CertInfoError { ReservedBitsSet(u8), WrongLength(usize) }

// ---- PIN Usage Policy (Discovery tag 5F2F, P1 §3.3.2) ------------------
pub struct PinUsagePolicy([u8; 2]);
impl PinUsagePolicy {
    pub const fn from_bytes(b: [u8; 2]) -> Result<Self, PolicyError>;  // b8, b2, b1 of byte 0 must be 0
    pub const fn app_pin_satisfies_acr(&self) -> bool;  // b7
    pub const fn global_pin(&self) -> bool;             // b6
    pub const fn occ(&self) -> bool;                    // b5
    pub const fn vci_implemented(&self) -> bool;        // b4
    pub const fn vci_without_pairing_code(&self) -> bool; // b3
}

// ---- PIN encoding (P2 §2.4.3) ------------------------------------------
pub const PIN_PAD_BYTE: u8 = 0xFF;
pub const fn pin_min_len() -> usize { 6 }   // 6..=8 digits, padded to 8
```

Design rules: `from_*` constructors return `Option`/`Result` and the enums are `#[non_exhaustive]` because the standard reserves
unspecified values for future use (P1 lines 469-476; 78 lines 706-707), so an unknown byte is not an error in decoding a card
but must not be mistaken for a known one. `ALL` tables are `const` arrays, so a test can walk them. No `Default`, no
`From<u8>` that cannot fail.

### 2.9 What to leave out, and why

- (Superseded.) This study excluded the container minimum capacities (P1 Table 8) and the "Max. Bytes" columns because the
  footnote markers are glued onto the numbers in both text extractions ("1856" printed as 185619, "2816" as 281618, "4000" as
  400020, "12704" as 1270421). They are separate text runs in the PDF (markers 6.5 pt, figures 10 pt), and a run-level
  extraction separates them. They are now built: `DataObject::min_capacity()` (Table 8, keyed by container ID) and
  `DataObject::elements()` (`Element`, `ElementType`, `MaxBytesNote`; Tables 9 to 44). Table 20's "124" is 1. One cell stays
  unread: Tables 39 and 40 print "1856Error! Bookmark not defined." where the marker belongs, so the figure 1856 is clean but
  whether it is a recommended length is not stated, and `MaxBytesNote::Unread` records that. Table 19 prints "12" for the
  Discovery AID element where §3.3.2 shows `4F 0B` (11 bytes); the crate follows §3.3.2.
- SP 800-73 Part 3: names only, now in `client` (`ClientFunction`, `ReturnCode`, the connection description and
  authenticator templates). The standard gives no numeric return codes, so none are encoded; the Part 3 client behaviour (what
  a middleware does with the card) is not modelled.
- Secure messaging (P2 §4): the constants are built as `secure_messaging` (Table 18 cipher suites, §4.1.6 `len`, §4.1.7 label and
  MAC length, Tables 19, 20 and 21, the framing lengths and counters of §4.2). Not built: the protocol steps (§4.1.1, §4.1.2),
  the KDF `OtherInfo` byte strings (§4.1.6), key confirmation and CMAC arithmetic, and any TLV codec; those are a protocol, not a
  table, and the crate holds no cryptography. Stale or conflicting text noted while reading: §4.1.5 says "Table 15 specifies the
  format for the secure messaging CVC" where Table 19 is meant; Table 19 gives ECDSA for CICC's signature while Table 20 gives RSA
  with SHA-256 for the Intermediate CVC (both kept as printed); Part 2 §3.2.1.3 says "See Part 1, Table 4a" (there is none); Part 3
  §3.4.2 says the cryptographic mechanism is in "Part 1, Table 7" (Table 7 is the status words; the mechanism identifiers are
  Table 6).

### 2.10 Rules checked beside the parsers

The template parsers check the shape of what they read. Two rules of value are functions a caller applies, so that a
card with one wrong item is still readable.

- `rsa_exponent_in_range`: odd, at least 65537, less than 2^256 (SP 800-78-5 §3.1, the range applications should
  process; §6.2, Table 9). Generation itself uses 65537 exactly (§3.1).
- `ApplicationProperties::secure_messaging_suite`: `27` or `2E` in `AC`, not both (SP 800-73-5 Part 2 §3.1.1).

Not checked: that an ECC point is on its curve, and the value lengths inside `7C` (Part 2 §3.2.4, Table 7 states none).

### 2.11 Test vectors

Marked T = taken from the text as printed; C = constructed by me from the text's rules. Each lists the mistake it catches.

| # | Vector | Src | Catches |
|---|---|---|---|
| 1 | `PIV_AID == A0 00 00 03 08 00 00 10 00 01 00`, length 11; `PIV_AID_TRUNCATED == A0 00 00 03 08 00 00 10 00`, length 9; `PIV_AID[..5] == PIV_RID` | T (P1 lines 483, 494, 485) | a dropped or transposed byte; confusing the RID with the AID; confusing PIX version `01 00` with application `00 00 10 00` |
| 2 | Discovery AID element: `4F 0B` followed by `PIV_AID` | T (P1 line 801) | length byte 0x0C taken from Table 19's "12" |
| 3 | Object tag for CHUID is `5F C1 02` | T (P1 line 1257) | the layout-text row shift that puts 5FC107 beside the CHUID |
| 4 | `DataObject::CardAuthCert.tag() == 5F C1 01` and `.certificate_slot() == 9E`; `PivAuthCert` 5FC105/9A; `SignatureCert` 5FC10A/9C; `KeyManagementCert` 5FC10B/9D | T (P1 Table 8 names carry the key reference) | swapping 9C and 9D certs (5FC10A vs 5FC10B); mapping 5FC101 to 9A because it is "first" |
| 5 | `DATA_OBJECT_COUNT == 36`; mandatory count 7, conditional 2, optional 27; tags pairwise distinct; container IDs pairwise distinct; OIDs pairwise distinct | T (P1 lines 503-526, 1231) | a skipped or duplicated row in the table |
| 6 | For n in 1..=20: `RetiredSlot(n).key_ref() == 0x81+n`, tag `5FC10C+n`, container `0x1000+n`, OID `...16.n`; n=1 gives 82/5FC10D/1001, n=20 gives 95/5FC120/1014 | T endpoints (Table 8: Retired 1 is '82', 0x1001, 5FC10D; Retired 20 is '95', 0x1014, 5FC120); the formula is C | off-by-one at either end; the 5FC10C key history tag being taken as retired 1 |
| 7 | Tag list length: `PivAuthCert.tag().tag_list_lc() == 5`, `Discovery == 3`, `BitGroupTemplate == 4` | T (P2 footnote 6 lines 813-814) | assuming every object tag is three bytes |
| 8 | `Discovery` and `BitGroupTemplate` have `ResponseWrapper::OwnTag`, all others `Tag53` | T (P2 lines 790-804) | unwrapping 7E as if it were `53` |
| 9 | Key reference constants: 04, 9A, 9B, 9C, 9D, 9E; retired 82..=95 all valid; 96..=9F other than 96, 97, 98 are not key refs; `KeyRef::new(0x96) == None` (it is an `AuthRef`) | T (P1 Tables 4, 5) | mixing the PIN/OCC reference space with the key reference space (P2 VERIFY refers to Table 4, GA to Table 5) |
| 10 | Every defined reference value satisfies `v & 0x60 == 0` | T (P1 lines 1431-1433) | a typo such as 0xAA for 0x9A passing silently |
| 11 | `generatable`: true for 04, 9A, 9C, 9D, 9E; false for 9B and 82..95 | T (P2 line 1363) | allowing key generation on the administration key |
| 12 | Algorithm bytes: 05 RSA3072, 06 RSA1024, 07 RSA2048, 08/0A/0C AES-128/192/256, 11 P-256, 14 P-384, 27 CS2, 2E CS7; `from_byte(0x01) == None`, `from_byte(0x2F) == None` | T (78 Table 9) | reserved values accepted; RSA 2048 and 3072 swapped (05 vs 07 is a classic mistake) |
| 13 | `ec_point_len(P-256) == 65`, `P-384 == 97`; `rsa_modulus_len` 128, 256, 384 | T for 65 and 97 (P2 lines 1408-1409), C for RSA | confusing coordinate size with point size (32 vs 65) |
| 14 | `allowed_for` table: 9A with Rsa2048 true Through2030, false After2030; 9A with Rsa3072 true both; Rsa1024 allowed only on 82..95; 9B with 3DES true Through2030 only; 9B with Aes128 true both; 04 allows only 27 and 2E | T (78 Table 10) | forgetting the 2030 cut-off; allowing RSA 1024 on live keys |
| 15 | Mechanism ids: `MechanismId::from_byte(0x06) == None`; 05, 07 take an exponent, 11, 14 do not | T (P1 Table 6) | allowing RSA 1024 or symmetric keys in GENERATE |
| 16 | `StatusWord(0x9000).kind() == Success`; `0x61 0x1F` is `MoreData(0x1F)`; `0x63C0` is `RetriesLeft(0)`; `0x63C2` is `RetriesLeft(2)`; `0x6300` is `VerificationFailed`, not `RetriesLeft(0)` | T for the families (P1 Table 7), C for the sample values | treating `63 00` as `63 C0`; treating `63 CX` as a fixed value |
| 17 | `Command::Select.allows(6A82)` and not `6982`; `GetData.allows(6A82)`; `Verify.allows(6983)`; `PutData.allows(6983)` is false; `GenerateKeyPair.allows(6A86)` | T (P2 per-command tables) | one global set used for all commands |
| 18 | `StatusWord(0x6A82)` has one `StatusKind::NotFound`; no separate constant for application vs object | T (P1 line 1660) | splitting one SW into two meanings |
| 19 | `CertInfo::from_byte(0x00)` uncompressed, `0x01` gzip; `0x02`, `0x04`, `0x80`, `0x03` are errors | T for 0x00 and 0x01 (P1 lines 2465-2467), C for the rejected values | the existing crate's `== 1` test, which treats 0x02 as uncompressed; reading b1 as b0 |
| 20 | A certificate object `53 L { 70 L cert, 71 01 01, FE 00 }`: tags in order 70, 71, FE; `tag::CERT == 0x70`, `CERT_INFO == 0x71`, `ERROR_DETECTION == 0xFE` | T for the element order (P1 line 1813-1815, Tables 11, 16-18) | swapping 70 and 71 (the ROADMAP calls 71 "the compression flag", 70 is the cert) |
| 21 | Empty object bytes `53 00` decode to a zero-length value (tag 53, length 0) at the TLV level | C from P1 §4.1.1 line 1226 and P2 line 802 | treating `53 00` as an error; also: the model does not say what "empty" means for a slot, that is the codec's job |
| 22 | PIN Usage Policy: first byte with b8 set, or b2 or b1 set, is rejected; `0x40` gives app PIN true, all else false; `0x68` is b7, b6, b4 (VCI) with b3 = 0 (pairing code required) | T for bit meanings (P1 lines 806-822), C for the example bytes (I chose them; P1 Table 1 lists the standard's acceptable values and I did not read it) | bit numbering off by one (b1 is the least significant); accepting a policy with reserved bits |
| 23 | PIN padding: `"123456"` becomes `31 32 33 34 35 36 FF FF`; pad byte is `FF`; length 6..=8 | T (P2 lines 544-547) | padding with 00 or 20 |
| 24 | VERIFY header for the application PIN: `00 20 00 80 08` then 8 bytes; no-data form `00 20 00 80` | C from P2 lines 965-985, 879-881 | P1/P2 swapped; Lc 06 instead of the padded 08 |
| 25 | GET DATA header for the Card Authentication cert: `00 CB 3F FF 05 5C 03 5F C1 01 00`; for Discovery `00 CB 3F FF 03 5C 01 7E 00`; for BIT group `00 CB 3F FF 04 5C 02 7F 61 00` | the first is the card trace in `tests/piv_objects.rs`; the other two are C from footnote 6 | Lc not 05 for the short tags |
| 26 | SELECT with the full AID: `00 A4 04 00 0B A0 00 00 03 08 00 00 10 00 01 00 00`; with the truncated AID: `00 A4 04 00 09 A0 00 00 03 08 00 00 10 00 00` | C from P2 lines 694-712 | Lc 0B vs 09; missing Le |
| 27 | GENERATE EC response length: tag `86` L = 65 for P-256 and 97 for P-384 | T (P2 lines 1407-1409) | counting the `04` prefix twice |
| 28 | ECDH on 9D, P-256: data field `7C L1 {82 00, 85 L2 {04 || X || Y}}` with L2 = 65; response shared secret Z is 32 bytes | T (P2 lines 2768-2781) | using tag 81 instead of 85 for the ECDH point; this is also the operation 9A, 9C and 9E must refuse (row 5b of section 1) |

`piv-card`'s existing test `tests/piv_objects.rs::get_data_matches_the_card_trace` already pins vector 25 (first form) and
`select_piv_matches_the_wire_bytes` pins part of vector 26. Vectors 3-8 and 14 would have caught the hazard described in section 0.

---

## 3. What I did not verify

- Anything about that one card: that 5FC10B is empty, that it returns `53 00` with `90 00`, that a gzip cert is in 5FC101, and that
  scdaemon rejects it. Observations only; no card was touched.
- SP 800-73-5 Part 3 (client API) was not read for this study (later read for the `client` module: entry-point names, return
  code lists, Tables 1 to 3); FIPS 201-3 was not consulted (the statement that a government email account makes
  the 9C and 9D certificates mandatory is taken from P1 lines 514-517).
- P1 Table 1 (PIN Usage Policy values) and P1 Table 7's use in Part 3 were not read.
- Four OIDs (Iris, BIT group, SM Certificate Signer, Pairing Code: `2.16.840.1.101.3.7.2.16.21..24`) were assigned by column order and
  count, not by a visible row; container IDs and tags for them are directly printed and consistent between Tables 2, 3 and 8.
- Table 4 retry and unblock cells, and container minimum capacities, were ambiguous in both text extractions and I used
  neither. Both are now built (sections 2.4 and 2.9): the Table 4 cells from the raw extraction, the capacities and elements
  from the PDF text runs. Settled afterwards: the check marks of P1 Table 1 are Wingdings glyphs whose columns are recoverable from their x positions
  (all twelve rows agree with the bit meanings of §3.3.2); the marker of Tables 39 and 40 is a bold Word field error, not a
  footnote number (Table 38 carries a plain "28"), so the standard does not say and the crate keeps `MaxBytesNote::Unread`; the
  conflict between Table 4 and Part 2 §3.2.1 footnote 7 is exposed as two methods, not reduced to one.
- All tables were read from two text extractions of the PDFs, not from page images. I did not render pages. Where the two agreed I
  treated the table as read; where only one could be read cleanly I said so.
- No Rust code was written, compiled, or run; the API in 2.8 is a sketch and has not been type-checked.
- `docs/landscape.md`, `docs/plan.md`, `docs/layout.md`, `docs/msrv.md`, `README.md`, `reader_hardware.rs` and `smoke.rs` were not read
  (not requested). RFC 1952's status was checked with rfclib; RFC 1951 was not.
