//! Little-endian field readers (USB 2.0 §8.1) and the macros that generate views.
//!
//! Callers guarantee `off + width <= b.len()`; every view checks its minimum size first.

/// Reads one byte at `off`.
pub(crate) fn u8_at(b: &[u8], off: usize) -> u8 {
    b[off]
}

/// Reads a little-endian `u16` at `off`.
pub(crate) fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

/// Reads a little-endian `u32` at `off`.
pub(crate) fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Generates documented, `#[must_use]` accessors that read a field at a fixed offset.
macro_rules! accessors {
    ($($(#[$m:meta])* $name:ident : $t:ty = $f:ident @ $off:expr;)*) => {
        $(
            $(#[$m])*
            #[must_use]
            pub fn $name(&self) -> $t {
                $crate::util::$f(self.0, $off)
            }
        )*
    };
}

/// Generates a borrowed view over one standard-framed descriptor with a fixed minimum size.
macro_rules! view {
    (
        $(#[$meta:meta])*
        $name:ident, kind: $kind:expr, ty: $ty:expr, min: $min:expr
    ) => {
        $(#[$meta])*
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct $name<'a>(&'a [u8]);

        impl<'a> $name<'a> {
            /// Smallest `bLength` this descriptor may carry (the size its field table defines).
            pub const MIN_LEN: u8 = $min;

            /// Interprets one framed descriptor, ignoring any bytes beyond the defined size.
            ///
            /// # Errors
            ///
            /// `BadType` when the type byte is not the one this view expects, `BadLength`
            /// when the descriptor is shorter than the size its table defines.
            pub fn parse(raw: $crate::RawDescriptor<'a>) -> Result<Self, $crate::Error> {
                if raw.descriptor_type != $ty {
                    return Err($crate::Error::BadType {
                        offset: raw.offset,
                        found: raw.descriptor_type.0,
                        expected: $ty,
                    });
                }
                if raw.bytes.len() < usize::from(Self::MIN_LEN) {
                    return Err($crate::Error::BadLength {
                        offset: raw.offset,
                        kind: $kind,
                        b_length: raw.b_length(),
                        min: Self::MIN_LEN,
                    });
                }
                Ok(Self(raw.bytes))
            }

            /// Parses the first descriptor found at the start of `bytes`.
            ///
            /// # Errors
            ///
            /// Any framing error of [`RawDescriptors`](crate::RawDescriptors), or the errors of
            /// [`parse`](Self::parse).
            pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, $crate::Error> {
                match $crate::RawDescriptors::new(bytes).next() {
                    Some(Ok(raw)) => Self::parse(raw),
                    Some(Err(e)) => Err(e),
                    None => Err($crate::Error::Truncated {
                        offset: 0,
                        needed: 2,
                        available: 0,
                    }),
                }
            }

            /// The descriptor's bytes, `bLength` of them.
            #[must_use]
            pub fn as_bytes(&self) -> &'a [u8] {
                self.0
            }
        }
    };
}
