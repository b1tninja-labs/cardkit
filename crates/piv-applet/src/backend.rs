//! The seam between the applet and the private keys: the applet holds no key and does no cryptography.

use piv_model::{AlgorithmId, KeyRef, MechanismId};

/// Why a [`KeyBackend`] did not do what it was asked. The applet turns each into a status word; no source read
/// gives the words for most of these (see the ROADMAP).
///
/// SP 800-73-5 Part 2 §3.2.4 and §3.3.2 (the response tables).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// The key reference holds no key.
    NoKey,
    /// The key of the reference is of another algorithm or mechanism than the one asked for.
    Algorithm,
    /// The backend does not implement this algorithm or operation.
    Unsupported,
    /// The input is not acceptable, for example a point that is not on the curve.
    InvalidInput,
    /// The operation failed.
    Failed,
}

/// The private-key operations the applet calls. A backend is trusted to do only what it is asked: whether the
/// cardholder or the administrator may use a key is decided by the applet before the call.
///
/// Outputs are written to a slice the applet supplies, and the length written is returned. The applet refuses a
/// length that does not fit the algorithm.
///
/// SP 800-73-5 Part 2 §3.2.4 (GENERAL AUTHENTICATE) and §3.3.2 (GENERATE ASYMMETRIC KEY PAIR).
pub trait KeyBackend {
    /// Generates a key pair for `key`, replacing what the reference held, and writes the public key to
    /// `public`: for an RSA mechanism the modulus alone, big-endian, as long as the modulus (the public
    /// exponent is 65537, SP 800-78-5 §3.1); for an ECC mechanism the point `04 || X || Y` (SP 800-73-5 Part 2
    /// §3.3.2, Table 13).
    ///
    /// # Errors
    ///
    /// [`KeyError`].
    fn generate(
        &mut self,
        key: KeyRef,
        mechanism: MechanismId,
        public: &mut [u8],
    ) -> Result<usize, KeyError>;

    /// Applies the private key of `key` to `input` and writes the result to `out`. For RSA this is the raw
    /// private-key operation on a block as long as the modulus (padding is done off the card, SP 800-73-5
    /// Part 2 Appendix A.4 and A.5.1; a signature and a key transport decryption are the same bytes on this
    /// interface). For ECC it is an ECDSA signature of the hash `input`, as the DER `Ecdsa-Sig-Value`
    /// (Appendix A.4.2).
    ///
    /// # Errors
    ///
    /// [`KeyError`].
    fn sign(
        &mut self,
        key: KeyRef,
        algorithm: AlgorithmId,
        input: &[u8],
        out: &mut [u8],
    ) -> Result<usize, KeyError>;

    /// Computes the ECC CDH shared secret `Z` (the X coordinate) of the private key of `key` and the other
    /// party's point `04 || X || Y`, and writes it to `out`.
    ///
    /// SP 800-73-5 Part 2 Appendix A.5.2.1.
    ///
    /// # Errors
    ///
    /// [`KeyError`].
    fn agree(
        &mut self,
        key: KeyRef,
        algorithm: AlgorithmId,
        peer: &[u8],
        out: &mut [u8],
    ) -> Result<usize, KeyError>;
}

/// The backend of an applet that was given none: every operation is [`KeyError::Unsupported`].
#[derive(Clone, Copy, Debug, Default)]
pub struct NoKeys;

impl KeyBackend for NoKeys {
    fn generate(&mut self, _: KeyRef, _: MechanismId, _: &mut [u8]) -> Result<usize, KeyError> {
        Err(KeyError::Unsupported)
    }

    fn sign(
        &mut self,
        _: KeyRef,
        _: AlgorithmId,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, KeyError> {
        Err(KeyError::Unsupported)
    }

    fn agree(
        &mut self,
        _: KeyRef,
        _: AlgorithmId,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, KeyError> {
        Err(KeyError::Unsupported)
    }
}
