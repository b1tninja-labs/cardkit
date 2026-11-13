//! Shared test vectors.
//!
//! Every byte string here was CONSTRUCTED from the field tables of the standards (see
//! `docs/design/usb-descriptors.md` section 6); none was taken from a device or copied from a
//! standard. The vendor and product IDs 0x1234 and 0xABCD are made-up placeholders, not real
//! assignments. Each vector's length and every offset were recomputed independently while
//! writing the tests (the design notes only verified 54 and 93).
// Each test binary uses a different subset of these helpers.
#![allow(dead_code)]

/// Parses a whitespace-separated hex string.
pub fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).expect("hex byte"))
        .collect()
}

/// constructed: V-DEV, 18 bytes.
pub fn dev() -> Vec<u8> {
    hex("12 01 00 02 00 00 00 08 34 12 CD AB 00 01 01 02 03 01")
}

/// constructed: V-QUAL, 10 bytes.
pub fn qual() -> Vec<u8> {
    hex("0A 06 00 02 00 00 00 40 01 00")
}

/// constructed: V-CFG, 9 bytes.
pub fn cfg() -> Vec<u8> {
    hex("09 02 5D 00 01 01 00 A0 32")
}

/// constructed: V-OSC, 9 bytes; 25 = 9 + 9 + 7.
pub fn osc() -> Vec<u8> {
    hex("09 07 19 00 01 01 00 80 32")
}

/// constructed: V-IF-CCID, 9 bytes.
pub fn if_ccid() -> Vec<u8> {
    hex("09 04 00 00 03 0B 00 00 04")
}

/// constructed: V-IF-ICCD-A, 9 bytes.
pub fn if_iccd_a() -> Vec<u8> {
    hex("09 04 00 00 00 0B 00 01 00")
}

/// constructed: V-IAD, 8 bytes.
pub fn iad() -> Vec<u8> {
    hex("08 0B 00 01 0B 00 00 05")
}

/// constructed: V-EP-BO, 7 bytes.
pub fn ep_bulk_out() -> Vec<u8> {
    hex("07 05 01 02 40 00 00")
}

/// constructed: V-EP-BI, 7 bytes.
pub fn ep_bulk_in() -> Vec<u8> {
    hex("07 05 82 02 40 00 00")
}

/// constructed: V-EP-INT, 7 bytes.
pub fn ep_int() -> Vec<u8> {
    hex("07 05 83 03 08 00 FF")
}

/// constructed: V-STR0, 4 bytes.
pub fn str0() -> Vec<u8> {
    hex("04 03 09 04")
}

/// constructed: V-STR, 8 bytes ("ABC").
pub fn str_abc() -> Vec<u8> {
    hex("08 03 41 00 42 00 43 00")
}

/// constructed: V-CCID-SHORTAPDU, 54 bytes.
pub fn ccid_short_apdu() -> Vec<u8> {
    hex("36 21 10 01 00 07 03 00 00 00 FC 0D 00 00 F0 37 00 00 00 80 25 00 00 00 C2 01 00 00 FE 00 00 00
         00 00 00 00 00 00 00 00 BE 00 12 00 0F 01 00 00 FF FF 00 00 00 01")
}

/// constructed: V-CCID-PINPAD, 54 bytes.
pub fn ccid_pinpad() -> Vec<u8> {
    hex("36 21 10 01 01 03 03 00 00 00 FC 0D 00 00 F0 37 00 00 00 80 25 00 00 00 C2 01 00 00 FE 00 00 00
         00 00 00 00 00 00 00 00 8E 00 01 00 0F 01 00 00 FF FF 10 02 03 02")
}

/// constructed: V-ICCD-BULK, 54 bytes (values of ICCD 1.0 Table 5.1-1).
pub fn ccid_iccd_bulk() -> Vec<u8> {
    hex("36 21 10 01 00 01 02 00 00 00 FC 0D 00 00 FC 0D 00 00 00 80 25 00 00 80 25 00 00 00 FE 00 00 00
         00 00 00 00 00 00 00 00 40 08 02 00 0F 01 00 00 FF FF 00 00 00 01")
}

/// constructed: the 93-byte configuration blob of design section 6.3.
pub fn blob() -> Vec<u8> {
    let mut v = cfg();
    v.extend(if_ccid());
    v.extend(ccid_short_apdu());
    v.extend(ep_bulk_out());
    v.extend(ep_bulk_in());
    v.extend(ep_int());
    v
}

/// Writes `wTotalLength` little-endian into bytes 2..4.
pub fn set_total(v: &mut [u8], total: u16) {
    v[2..4].copy_from_slice(&total.to_le_bytes());
}

/// constructed: the blob with its interface replaced by the ICCD bulk class descriptor
/// (protocol 00h, three endpoints), so that `classify` has to use the fingerprint.
pub fn blob_iccd_bulk() -> Vec<u8> {
    let mut v = cfg();
    v.extend(if_ccid());
    v.extend(ccid_iccd_bulk());
    v.extend(ep_bulk_out());
    v.extend(ep_bulk_in());
    v.extend(ep_int());
    v
}

/// constructed: a configuration header followed by `parts`, with `wTotalLength` set to the
/// real total.
pub fn assemble(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = cfg();
    for p in parts {
        v.extend_from_slice(p);
    }
    let total = u16::try_from(v.len()).expect("fits");
    set_total(&mut v, total);
    v
}
