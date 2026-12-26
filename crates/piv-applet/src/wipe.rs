//! Overwriting buffers that held key operation data.

/// Sets `bytes` to zero and passes the slice through [`core::hint::black_box`], so that the compiler is less
/// likely to drop the writes as dead stores.
///
/// Best effort only: `black_box` is a hint with no guarantee, and copies the compiler made itself (registers,
/// moved values) are not reached. The crate forbids `unsafe` and takes no dependency for a stronger wipe.
pub(crate) fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    core::hint::black_box(bytes);
}
