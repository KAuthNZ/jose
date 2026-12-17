use super::signer_errors::SignerErrors;

use crate::jwa::SigningAlgorithm;

/// What signs the signing input of a JWS (RFC 7515 §5.1): a key of this crate, or a signer of
/// your own. Asked once for each signature, the alg it answers is the one the header gets and
/// the one its signature is held to.
#[diagnostic::on_unimplemented(
    message = "`{Self}` can't sign",
    label = "not a signer",
    note = "a public key only verifies: sign with its private key",
    note = "a JWK signs once it is bound to an algorithm, with `bind` or `bind_expected`",
    note = "a key held elsewhere, in an HSM or a KMS, signs through an implementation of `Signer`"
)]
pub trait Signer {
    /// The one alg it signs as.
    fn alg(&self) -> SigningAlgorithm;

    /// The `kid` of its key, if it has one: the header gets it when it names none of its own (RFC
    /// 7515 §4.1.4). A key read from a JWK has the one of its JWK (RFC 7517 §4.5); a bare key has
    /// none.
    fn kid(&self) -> Option<&str> {
        None
    }

    /// The signature of `signing_input`, as JWA defines it for its [`alg`](Self::alg) (RFC 7518
    /// §3).
    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors>;
}
