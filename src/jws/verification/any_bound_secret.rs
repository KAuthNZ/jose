use super::sealed::Sealed;

use super::verifier::Verifier;

use crate::jwk::AnyBoundSecret;

use crate::jwa::SigningAlgorithm;

use super::verifier_errors::VerifierErrors;

/// The secret it holds verifies, under the alg it was bound to: a token that names another is
/// refused before its signature is checked (RFC 8725 §3.1).
impl Verifier for AnyBoundSecret {
    fn alg(&self) -> SigningAlgorithm {
        // The inherent one: a path names it before the one of this trait.
        AnyBoundSecret::alg(self)
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        match self {
            Self::Hs256(jwk) => jwk.key().verify(signing_input, signature),

            Self::Hs384(jwk) => jwk.key().verify(signing_input, signature),

            Self::Hs512(jwk) => jwk.key().verify(signing_input, signature),
        }
    }
}

impl Sealed for AnyBoundSecret {}
