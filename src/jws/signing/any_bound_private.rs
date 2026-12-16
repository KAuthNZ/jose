use super::signer::Signer;

use crate::jwk::AnyBoundPrivate;

use crate::jwa::SigningAlgorithm;

use super::signer_errors::SignerErrors;

/// The key it holds signs, under the alg it was bound to: the one its bind was given, never one a
/// token names.
impl Signer for AnyBoundPrivate {
    fn alg(&self) -> SigningAlgorithm {
        // The inherent one: a path names it before the one of this trait.
        AnyBoundPrivate::alg(self)
    }

    fn kid(&self) -> Option<&str> {
        AnyBoundPrivate::kid(self)
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        match self {
            Self::Es256(jwk) => jwk.key().sign(signing_input),

            Self::Es384(jwk) => jwk.key().sign(signing_input),

            Self::Es512(jwk) => jwk.key().sign(signing_input),

            Self::Rs256(jwk) => jwk.key().sign(signing_input),

            Self::Rs384(jwk) => jwk.key().sign(signing_input),

            Self::Rs512(jwk) => jwk.key().sign(signing_input),

            Self::Ps256(jwk) => jwk.key().sign(signing_input),

            Self::Ps384(jwk) => jwk.key().sign(signing_input),

            Self::Ps512(jwk) => jwk.key().sign(signing_input),

            Self::Ed25519(jwk) => jwk.key().sign(signing_input),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(jwk) => jwk.key().sign(signing_input),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(jwk) => jwk.key().sign(signing_input),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(jwk) => jwk.key().sign(signing_input),
        }
    }
}
