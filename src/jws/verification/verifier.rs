use crate::jwa::SigningAlgorithm;

use super::sealed::Sealed;

use super::verifier_errors::VerifierErrors;

/// What checks the signature of a JWS (RFC 7515 §5.2): a key of this crate. The mirror of
/// [`Signer`](crate::jws::Signer): the alg is the one of the key, never taken from the token
/// (RFC 8725 §3.1).
///
/// Sealed, unlike `Signer`: a verifier of your own could say yes to anything.
///
/// ```compile_fail,E0277
/// use kauthnz_jose::jws::Verifier;
///
/// use kauthnz_jose::jws::VerifierErrors;
///
/// use kauthnz_jose::jwa::SigningAlgorithm;
///
/// struct SaysYes;
///
/// impl Verifier for SaysYes {
///     fn alg(&self) -> SigningAlgorithm {
///         SigningAlgorithm::Hs256
///     }
///
///     fn verify(&self, _: &[u8], _: &[u8]) -> Result<(), VerifierErrors> {
///         Ok(())
///     }
/// }
/// ```
pub trait Verifier: Sealed {
    /// The one alg it verifies.
    fn alg(&self) -> SigningAlgorithm;

    /// Whether `signature`, as JWA defines it for its [`alg`](Self::alg) (RFC 7518 §3), is the one
    /// of `signing_input`.
    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors>;
}
