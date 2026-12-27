# piv-model

The PIV data model as constants, enums and `const` lookup functions: the data objects of NIST SP 800-73-5 Part 1,
the key and authentication references, the algorithm identifiers of SP 800-78-5, the status words and command
headers of Part 2. `#![no_std]`, no allocation, no dependencies, no I/O.

Specification: `docs/design/piv-model.md`. Every public item cites the standard by section in its doc comment, in
the form `SP 800-73-5 Part 1 §4.2, Table 3`. Obligations and their tests: `ROADMAP.md`.

The answers a host reads are parsed without allocating, and written into a caller's buffer:
`ApplicationProperties` (SELECT), `DynamicAuthentication` (GENERAL AUTHENTICATE, command and response), and
`ControlReference` and `PublicKey` (the command and the response of GENERATE ASYMMETRIC KEY PAIR). They take the data field without the status word, after any GET RESPONSE.

Not here: a general TLV codec, the secure messaging protocol (Part 2 §4; its constants are in `secure_messaging`), the client API's behaviour (Part 3: only its entry-point names, return codes and two templates are here, in
`client`), biometric formats,
FIPS 201 policy.

## Left out on purpose

- Nothing of Part 1 Tables 4 and 8 to 44 is left out any more. The glued footnote digits of the text extraction
  (`185619`) are separate runs of text in the PDF (6.5 pt markers, 10 pt figures) and were read that way; see
  `ROADMAP.md`. One cell stays `MaxBytesNote::Unread`: the footnote marker of the certificate row of Tables 39 and
  40 is a bold Word field error ("Error! Bookmark not defined."; Table 38 has a plain `28`), so the standard does
  not say there whether 1856 is a recommended length. That is settled as unreadable in the source.
- Table 4 prints "Issuer Specific" as the retry counter of the pairing code (`98`), while Part 2 §3.2.1 footnote 7
  says it has no retry counter. `AuthRef::retry_limit` returns what Table 4 prints and `AuthRef::has_retry_counter`
  what the footnote says; the standard does not say which governs.
- Cross-references in the standard that point at the wrong table: Part 2 §3.2.1.3 "Part 1, Table 4a" (none exists),
  Part 2 §4.1.5 "Table 15" (Table 19 is meant), Part 3 §3.4.2 "Part 1, Table 7" for the mechanism (Table 6).
- Not derived from any printed sentence, kept as constructed arithmetic: three-key Triple DES as 192 bits and a
  48-byte P-384 coordinate (`ROADMAP.md`, `[unread]`).
- The secure messaging protocol (steps, KDF `OtherInfo`, CMAC, AES, ECDH) is not here; `secure_messaging` holds the
  constants of Part 2 §4 only.
- Part 1 Table 19 prints "Max. Bytes 12" for the Discovery AID element while §3.3.2 shows `4F 0B` (11 bytes). The
  crate follows §3.3.2 (`DISCOVERY_AID_LEN`).
- The check marks of Part 1 Table 1 (PIN Usage Policy) are Wingdings glyphs that neither text extraction keeps. They
  were read from the PDF by x position and every row agrees with the bit meanings of §3.3.2; `tests/wire.rs`
  carries the transcription.
- Part 3 prints return codes by name only; none has a number here. Its `-layout` text extraction displaces the
  `PIV_OK` of `pivConnect` and the return codes of `pivPutData`; the raw extraction prints them in place and the lists
  are read from it. Part 3's cross-references are not followed (see above for the one that is wrong).

## Mutation log

The full list is in `ROADMAP.md`, including the 2026-12 round (secure messaging constants, Table 1, `has_retry_counter`, the Part 3 lists, 3DES key size). This crate's mutations are not numbered; the Part 3 ones added with the `client`
module (no earlier id exists to continue from) are the eleven at the end of that list: each was applied to
`src/client.rs` alone, `cargo test -p piv-model --test client` was run, the failing tests were noted, and the file was
restored (`diff` against a copy confirmed it).

## The note on key `9E`

SP 800-73-5 Part 2 §3.2.4 says "Exponentiation SHALL NOT be allowed on keys 9A, 9C, and 9E". This crate follows the
design document's reading: in Table 7 "Exponentiation" is the name of tag `85`, "a parameter used in ECDH key
agreement protocol", so the sentence is about the ECDH operation. It does not name RSA and does not by itself
forbid RSA decryption on `9E`. No function here encodes a rule that it does; `tag::EXPONENTIATION` is the tag the
sentence is about.

## Deviations from the design document's API sketch (section 2.8)

Each is a place where the sketch did not compile, was not idiomatic, or could not hold what the standard says.

1. `AlgorithmId::allowed_for(self, key, era, symmetric: bool)` became `allowed_for(self, key, era)`. A bool that
   only means something for `9E` is a trap. Table 10 has two rows for `9E`, so there is a `KeyRow` enum
   (`KeyRow::of(KeyRef)` gives the primary row, `9E` being the asymmetric one), `KeyRow::permitted(era)` and
   `AlgorithmId::allowed_for_row(row, era)`. The symmetric Card Authentication key is
   `KeyRow::CardAuthenticationSymmetric`.
2. `Command::defined_status` returns `&'static [StatusPattern]`, not `&[StatusKind]`. `61 xx` and `63 CX` are
   families and `StatusKind::RetriesLeft(u8)` cannot be compared as a list member. `StatusPattern` is
   `Exact(StatusWord) | MoreData | RetriesLeft`.
3. There is no `Command` variant for "secure messaging overall" (it is not a command). The set of §4.2.7 is the
   constant `SECURE_MESSAGING_STATUS`. `Command::KeyEstablishment` is a variant (INS `87`, §4.1.8).
4. `Access` has four values the sketch lacked, needed by Tables 4 and 5: `Never`, `PinAlwaysOrOccAlways`,
   `VciAndPinAlwaysOrOccAlways` and `SecureMessaging`. `KeyRef::security_condition` returns `(Access, Access)` as
   sketched; `AuthRef` also gets `kind()` (`AuthKind`) and `security_condition()`.
5. `Command` gained `cla_values()` (the CLA values each command syntax allows) and the `header` module holds the
   CLA, INS, P1, P2, Lc and Le constants of §3.1 to §3.3.
6. `RetiredSlot::key_ref` needs an unchecked `KeyRef` constructor, so `KeyRef::from_raw` is `pub(crate)`;
   `KeyRef::retired_slot()` is the inverse, and `DataObject::index()` gives the position in `DataObject::ALL`.
   `DataObject::ALL` is built by a `const` block rather than listed by hand.
7. `CertInfo` gained `from_value(&[u8])` (checks the one-byte length, hence `WrongLength`) and `byte()`;
   `CertInfoError::ReservedBitsSet` carries the whole offending byte.
8. `pin_min_len()` is replaced by the constants `PIN_MIN_LEN`, `PIN_MAX_LEN`, `PAIRING_CODE_LEN`, `PUK_LEN`, and
   there is `pad_pin(&[u8]) -> Result<[u8; 8], PinError>`, which the design's test vector 23 needed.
   `PinUsagePolicy` gained `bytes()` and `first_byte_in_table_1()`; its error type is `PolicyError`.
9. `StatusWord` gained named constants for the fixed rows of Table 7, `from_bytes`, `more_data` and
   `retries_left_word`. The sketch's `MORE_DATA_BASE` is `MORE_DATA_SW1`.
10. The `tag` module's `KEYGEN_TEMPLATE` is `ALGORITHM_TEMPLATE` (`AC` is both the APT algorithm template and the
    GENERATE control reference template), tags `80`/`81` carry both a Table 7 name (`WITNESS`, `CHALLENGE`) and a
    Table 11 name (`MECHANISM_IDENTIFIER`, `MECHANISM_PARAMETER`), and the per-object submodules are `ccc`,
    `chuid`, `biometric`, `security_object`, `printed_info`, `discovery`, `key_history`, `bit_group`, `smcs`,
    `pairing`. Two-byte tags are `u16`.
11. `ObjectTag::as_bytes` is `const`, built on `split_at`. `from_tag` is a `const fn` that loops over a private
    table, so no allocation and no hash is needed.
12. `EMPTY_DATA_OBJECT` (`53 00`), `DATA_MODEL_NUMBER`, `DATA_MODEL_VERSION` and `DISCOVERY_AID_LEN` are
    constants the sketch did not list; the first is the design's vector 21.
13. `DataObject` and `AlgorithmId` are `non_exhaustive` as sketched, and so are `StatusKind` and `Command`. The
    enums that mirror a closed table (`Access`, `Requirement`, `KeyKind`, `Era`) are not.
14. The design document (§2.1) puts a TLV codec out of scope. Four templates now have parsers and builders, over a
    private reader and writer (`src/tlv.rs`) that is not offered to callers. Still no APDU is built. Left out: the
    other templates (`53` objects, the certificate and other containers, the secure
    messaging ones) and the checks listed as `[open]` in `ROADMAP.md`. No vector is from a card: a card that pads an RSA modulus
    with a leading `00` would be refused. `00` and `FF` around a template are accepted, inside one refused (ISO/IEC
    7816-4:2005 §5.2.2.1). The secure messaging key establishment command has its own writer,
    `DynamicAuthentication::write_key_establishment` (Part 2 §4.1.8).

## Not verified

- The MSRV (1.85) was built and tested by hand on 2026-11-13 (`cargo +1.85.0 test`). The `msrv` job of GitHub Actions run 43543617695 on `main` (2026-11-14) ran `cargo test` on 1.85 and concluded success.
- No `std` feature (the sketch's optional `Display`/`Error`) was added.
