use crate::jwa::Hs256;

use crate::jwa::Hs384;

use crate::jwa::Hs512;

use crate::jwk::key::Jwk;

use crate::key::Secret;

use zeroize::Zeroizing;

use crate::jwa::SigningAlgorithm;

use crate::jwk::key::ExportErrors;

use crate::jwa::TypedSigningAlgorithm;

/// A secret JWK bound to an algorithm chosen at run time, as [`AnyBoundPublic`].
///
/// [`AnyBoundPublic`]: super::AnyBoundPublic
pub enum AnyBoundSecret {
    Hs256(Jwk<Secret<Hs256>>),

    Hs384(Jwk<Secret<Hs384>>),

    Hs512(Jwk<Secret<Hs512>>),
}

impl AnyBoundSecret {
    pub fn kid(&self) -> Option<&str> {
        match self {
            Self::Hs256(key) => key.kid(),

            Self::Hs384(key) => key.kid(),

            Self::Hs512(key) => key.kid(),
        }
    }

    /// The algorithm it was bound to at run time: its variant.
    pub fn alg(&self) -> SigningAlgorithm {
        match self {
            Self::Hs256(_) => Hs256::ALG,

            Self::Hs384(_) => Hs384::ALG,

            Self::Hs512(_) => Hs512::ALG,
        }
    }

    /// Its JWK with the secret, as [`Jwk::into_private_json`] of the key it holds. It takes the
    /// key.
    pub fn into_private_json(self) -> Result<Zeroizing<String>, ExportErrors> {
        match self {
            Self::Hs256(key) => key.into_private_json(),

            Self::Hs384(key) => key.into_private_json(),

            Self::Hs512(key) => key.into_private_json(),
        }
    }
}
