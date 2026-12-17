//! PIN encoding (Part 2 §2.4.3) and the PIN Usage Policy of the Discovery Object (Part 1 §3.3.2).

/// The pad byte, `FF`, appended to a PIV Card Application PIN (or Global PIN) shorter than 8 bytes.
///
/// SP 800-73-5 Part 2 §2.4.3.
pub const PIN_PAD_BYTE: u8 = 0xFF;
/// The minimum PIN length, 6 bytes.
///
/// SP 800-73-5 Part 2 §2.4.3: "the PIV Card Application PIN SHALL be between 6 and 8 bytes in length".
pub const PIN_MIN_LEN: usize = 6;
/// The maximum PIN length and the length of the padded value, 8 bytes.
///
/// SP 800-73-5 Part 2 §2.4.3.
pub const PIN_MAX_LEN: usize = 8;
/// The length of the pairing code, exactly 8 bytes (decimal digits `0x30` to `0x39`).
///
/// SP 800-73-5 Part 2 §2.4.3; Part 1 §5.1.3.
pub const PAIRING_CODE_LEN: usize = 8;
/// The length of the PUK, 8 bytes of any value.
///
/// SP 800-73-5 Part 2 §2.4.3.
pub const PUK_LEN: usize = 8;

/// Why a PIN could not be encoded.
///
/// SP 800-73-5 Part 2 §2.4.3.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum PinError {
    /// The PIN is not 6 to 8 bytes long; the payload is the length found.
    Length(usize),
    /// A byte is not an ASCII decimal digit (`0x30` to `0x39`).
    NotDigit,
}

/// Pads a PIN to the 8 bytes presented to the card: the PIN bytes followed by `FF`.
///
/// For example `"123456"` becomes `31 32 33 34 35 36 FF FF`. The standard also says the card enforces
/// these rules; this function lets a caller reject a bad PIN before it costs a retry.
///
/// # Errors
///
/// [`PinError::Length`] unless the PIN is 6 to 8 bytes, [`PinError::NotDigit`] if any byte is outside
/// `0x30..=0x39`.
///
/// SP 800-73-5 Part 2 §2.4.3.
pub const fn pad_pin(pin: &[u8]) -> Result<[u8; PIN_MAX_LEN], PinError> {
    if pin.len() < PIN_MIN_LEN || pin.len() > PIN_MAX_LEN {
        return Err(PinError::Length(pin.len()));
    }
    let mut out = [PIN_PAD_BYTE; PIN_MAX_LEN];
    let mut i = 0;
    while i < pin.len() {
        if pin[i] < 0x30 || pin[i] > 0x39 {
            return Err(PinError::NotDigit);
        }
        out[i] = pin[i];
        i += 1;
    }
    Ok(out)
}

/// Why a PIN Usage Policy was rejected.
///
/// SP 800-73-5 Part 1 §3.3.2.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum PolicyError {
    /// Bit b8, b2 or b1 of the first byte is set; the payload is the first byte.
    ReservedBitsSet(u8),
}

/// The PIN Usage Policy, the two-byte value of tag `5F2F` in the Discovery Object.
///
/// SP 800-73-5 Part 1 §3.3.2. First byte: bit 7 is set to 1 to indicate that the PIV Card Application
/// PIN satisfies the access control rules; bit 6 says the optional Global PIN does; bit 5 the optional
/// OCC; bit 4 that the optional VCI is implemented; bit 3 is zero if the pairing code is required to
/// establish a VCI and one if a VCI is established without it; "Bits 8, 2, and 1 of the first byte SHALL
/// be set to zero". Bit b1 is the least significant bit. The second byte is `0x10` (the PIV Card
/// Application PIN is primary) or `0x20` (the Global PIN is); it is RFU and `0x00` if bit 6 is zero. The
/// second byte is not validated here.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct PinUsagePolicy([u8; 2]);

/// The twelve first-byte values listed in Part 1 Table 1: all have b7 set, and b3 set only with b4. The
/// check marks of that table are Wingdings glyphs, read by their column position in the PDF and
/// transcribed in `tests/wire.rs`.
const TABLE_1_FIRST_BYTES: [u8; 12] = [
    0x40, 0x48, 0x4C, 0x50, 0x58, 0x5C, 0x60, 0x68, 0x6C, 0x70, 0x78, 0x7C,
];

impl PinUsagePolicy {
    /// Accepts any value whose first byte has b8, b2 and b1 clear.
    ///
    /// # Errors
    ///
    /// [`PolicyError::ReservedBitsSet`] if b8, b2 or b1 of the first byte is set.
    ///
    /// SP 800-73-5 Part 1 §3.3.2.
    pub const fn from_bytes(b: [u8; 2]) -> Result<Self, PolicyError> {
        if b[0] & 0x83 != 0 {
            Err(PolicyError::ReservedBitsSet(b[0]))
        } else {
            Ok(Self(b))
        }
    }

    /// The two bytes.
    #[must_use]
    pub const fn bytes(&self) -> [u8; 2] {
        self.0
    }

    /// Bit 7: the PIV Card Application PIN satisfies the access control rules.
    ///
    /// SP 800-73-5 Part 1 §3.3.2.
    #[must_use]
    pub const fn app_pin_satisfies_acr(&self) -> bool {
        self.0[0] & 0x40 != 0
    }

    /// Bit 6: the optional Global PIN satisfies the access control rules.
    ///
    /// SP 800-73-5 Part 1 §3.3.2.
    #[must_use]
    pub const fn global_pin(&self) -> bool {
        self.0[0] & 0x20 != 0
    }

    /// Bit 5: the optional OCC satisfies the access control rules.
    ///
    /// SP 800-73-5 Part 1 §3.3.2.
    #[must_use]
    pub const fn occ(&self) -> bool {
        self.0[0] & 0x10 != 0
    }

    /// Bit 4: the optional VCI is implemented.
    ///
    /// SP 800-73-5 Part 1 §3.3.2.
    #[must_use]
    pub const fn vci_implemented(&self) -> bool {
        self.0[0] & 0x08 != 0
    }

    /// Bit 3: one if a VCI is established without a pairing code, zero if the pairing code is
    /// required.
    ///
    /// SP 800-73-5 Part 1 §3.3.2.
    #[must_use]
    pub const fn vci_without_pairing_code(&self) -> bool {
        self.0[0] & 0x04 != 0
    }

    /// Whether the pairing code must be submitted to establish a VCI: the VCI is implemented (bit 4)
    /// and bit 3 is zero. This is the "Pairing Code Required" column of Table 1.
    ///
    /// SP 800-73-5 Part 1 §3.3.2 ("Bit 3 is set to zero if the pairing code is required to establish a
    /// VCI"), Table 1.
    #[must_use]
    pub const fn pairing_code_required(&self) -> bool {
        self.vci_implemented() && !self.vci_without_pairing_code()
    }

    /// Whether the first byte is one of the twelve values listed in Table 1.
    ///
    /// SP 800-73-5 Part 1 §3.3.2, Table 1.
    #[must_use]
    pub const fn first_byte_in_table_1(&self) -> bool {
        let mut i = 0;
        while i < TABLE_1_FIRST_BYTES.len() {
            if TABLE_1_FIRST_BYTES[i] == self.0[0] {
                return true;
            }
            i += 1;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_table_1_value_is_accepted() {
        for b in TABLE_1_FIRST_BYTES {
            let p = PinUsagePolicy::from_bytes([b, 0x00]).unwrap();
            assert!(p.first_byte_in_table_1());
            assert!(p.app_pin_satisfies_acr());
        }
    }

    #[test]
    fn pad_pin_rejects_bad_lengths_and_non_digits() {
        assert_eq!(pad_pin(b"12345"), Err(PinError::Length(5)));
        assert_eq!(pad_pin(b"123456789"), Err(PinError::Length(9)));
        assert_eq!(pad_pin(b"12345a"), Err(PinError::NotDigit));
        assert_eq!(pad_pin(b"12345678"), Ok(*b"12345678"));
    }
}
