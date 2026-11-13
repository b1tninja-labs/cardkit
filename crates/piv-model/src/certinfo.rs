//! The `CertInfo` byte, tag `71`.

/// Why a `CertInfo` value was rejected.
///
/// SP 800-73-5 Part 1 Appendix A (after Table 40).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum CertInfoError {
    /// Bits other than b1 are set; the payload is the offending byte.
    ReservedBitsSet(u8),
    /// The value of tag `71` is not exactly one byte long; the payload is the length found.
    WrongLength(usize),
}

/// The `CertInfo` byte of a certificate object.
///
/// SP 800-73-5 Part 1 Appendix A, after Table 40: bits `b8..b4` are RFU8 to RFU4, `b3` is `IsX509`, `b2`
/// is `CompressionTypeLsb` and `b1` is `CompressionTypeMsb`. `CompressionTypeMsb` SHALL be 0 for an
/// uncompressed certificate and 1 for GZIP (RFC 1951 and RFC 1952, footnote 29); `CompressionTypeLsb`
/// and `IsX509` SHALL be 0, "Thus ... `CertInfo` SHALL be 0x00" (uncompressed) or "0x01" (GZIP). The
/// standard names bit b1 `Msb` although it is the least significant bit; the number is what counts.
/// The constructors therefore accept `0x00` and `0x01` and nothing else, where a reserved bit set is
/// an error rather than "uncompressed".
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct CertInfo(u8);

impl CertInfo {
    /// `0x00`: the certificate is uncompressed.
    ///
    /// SP 800-73-5 Part 1 Appendix A, after Table 40.
    pub const UNCOMPRESSED: CertInfo = CertInfo(0x00);
    /// `0x01`: the certificate is GZIP-compressed.
    ///
    /// SP 800-73-5 Part 1 Appendix A, after Table 40.
    pub const GZIP: CertInfo = CertInfo(0x01);

    /// Accepts `0x00` and `0x01`.
    ///
    /// # Errors
    ///
    /// [`CertInfoError::ReservedBitsSet`] for any value with a bit other than b1 set.
    ///
    /// SP 800-73-5 Part 1 Appendix A, after Table 40.
    pub const fn from_byte(b: u8) -> Result<Self, CertInfoError> {
        if b & !0x01 == 0 {
            Ok(Self(b))
        } else {
            Err(CertInfoError::ReservedBitsSet(b))
        }
    }

    /// Reads the value of tag `71`, which must be exactly one byte.
    ///
    /// # Errors
    ///
    /// [`CertInfoError::WrongLength`] unless the slice has one byte, and
    /// [`CertInfoError::ReservedBitsSet`] as for [`CertInfo::from_byte`].
    ///
    /// SP 800-73-5 Part 1 Appendix A, Tables 11, 16 to 18 ("`CertInfo`, Fixed, 1").
    pub const fn from_value(v: &[u8]) -> Result<Self, CertInfoError> {
        if v.len() == 1 {
            Self::from_byte(v[0])
        } else {
            Err(CertInfoError::WrongLength(v.len()))
        }
    }

    /// The byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        self.0
    }

    /// Whether the certificate is GZIP-compressed.
    ///
    /// SP 800-73-5 Part 1 Appendix A, after Table 40.
    #[must_use]
    pub const fn is_gzip(self) -> bool {
        self.0 & 0x01 != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_two_values_are_valid() {
        let valid = (0..=255u8)
            .filter(|b| CertInfo::from_byte(*b).is_ok())
            .count();
        assert_eq!(valid, 2);
    }

    #[test]
    fn from_value_checks_the_length_first() {
        assert_eq!(
            CertInfo::from_value(&[]),
            Err(CertInfoError::WrongLength(0))
        );
        assert_eq!(
            CertInfo::from_value(&[0, 0]),
            Err(CertInfoError::WrongLength(2))
        );
        assert_eq!(CertInfo::from_value(&[1]), Ok(CertInfo::GZIP));
    }
}
