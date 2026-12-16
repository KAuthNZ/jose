use super::sealed::Sealed;

use super::verifier::Verifier;

use crate::jwk::AnyBoundPublic;

use crate::jwa::SigningAlgorithm;

use super::verifier_errors::VerifierErrors;

/// The key it holds verifies, under the alg it was bound to: a token that names another is refused
/// before its signature is checked (RFC 8725 §3.1).
impl Verifier for AnyBoundPublic {
    fn alg(&self) -> SigningAlgorithm {
        // The inherent one: a path names it before the one of this trait.
        AnyBoundPublic::alg(self)
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        match self {
            Self::Es256(jwk) => jwk.key().verify(signing_input, signature),

            Self::Es384(jwk) => jwk.key().verify(signing_input, signature),

            Self::Es512(jwk) => jwk.key().verify(signing_input, signature),

            Self::Rs256(jwk) => jwk.key().verify(signing_input, signature),

            Self::Rs384(jwk) => jwk.key().verify(signing_input, signature),

            Self::Rs512(jwk) => jwk.key().verify(signing_input, signature),

            Self::Ps256(jwk) => jwk.key().verify(signing_input, signature),

            Self::Ps384(jwk) => jwk.key().verify(signing_input, signature),

            Self::Ps512(jwk) => jwk.key().verify(signing_input, signature),

            Self::Ed25519(jwk) => jwk.key().verify(signing_input, signature),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(jwk) => jwk.key().verify(signing_input, signature),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(jwk) => jwk.key().verify(signing_input, signature),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(jwk) => jwk.key().verify(signing_input, signature),
        }
    }
}

impl Sealed for AnyBoundPublic {}
