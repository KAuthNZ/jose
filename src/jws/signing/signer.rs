use super::signer_errors::SignerErrors;

use crate::jwa::SigningAlgorithm;

/// What signs the signing input of a JWS (RFC 7515 §5.1): a key of this crate, or a signer of
/// your own. Asked once for each signature, the alg it answers is the one the header gets and
/// the one its signature is held to.
pub trait Signer {
    /// The one alg it signs as.
    fn alg(&self) -> SigningAlgorithm;

    /// The signature of `signing_input`, as JWA defines it for its [`alg`](Self::alg) (RFC 7518
    /// §3).
    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors>;
}
