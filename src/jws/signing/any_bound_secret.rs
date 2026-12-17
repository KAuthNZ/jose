use super::signer::Signer;

use crate::jwk::AnyBoundSecret;

use crate::jwa::SigningAlgorithm;

use super::signer_errors::SignerErrors;

/// The secret it holds signs, under the alg it was bound to: the one its bind was given, never one
/// a token names.
impl Signer for AnyBoundSecret {
    fn alg(&self) -> SigningAlgorithm {
        // The inherent one: a path names it before the one of this trait.
        AnyBoundSecret::alg(self)
    }

    fn kid(&self) -> Option<&str> {
        AnyBoundSecret::kid(self)
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        match self {
            Self::Hs256(jwk) => jwk.key().sign(signing_input),

            Self::Hs384(jwk) => jwk.key().sign(signing_input),

            Self::Hs512(jwk) => jwk.key().sign(signing_input),
        }
    }
}
