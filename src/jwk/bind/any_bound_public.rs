use crate::jwa::Es256;

use crate::jwa::Es384;

use crate::jwa::Es512;

use crate::jwa::Rs256;

use crate::jwa::Rs384;

use crate::jwa::Rs512;

use crate::jwa::Ps256;

use crate::jwa::Ps384;

use crate::jwa::Ps512;

use crate::jwa::Ed25519;

#[cfg(feature = "ml-dsa")]
use crate::jwa::MlDsa44;

#[cfg(feature = "ml-dsa")]
use crate::jwa::MlDsa65;

#[cfg(feature = "ml-dsa")]
use crate::jwa::MlDsa87;

use crate::jwk::key::Jwk;

use crate::key::Public;

use crate::jwk::Thumbprint;

use crate::jwa::SigningAlgorithm;

use crate::jwa::TypedSigningAlgorithm;

/// A public JWK bound to an algorithm chosen at run time, from configuration. One variant per
/// algorithm, named as its marker: once bound, the algorithm is never given again.
///
/// Without `Debug`, as [`Jwk`].
#[derive(Clone)]
pub enum AnyBoundPublic {
    Es256(Jwk<Public<Es256>>),

    Es384(Jwk<Public<Es384>>),

    Es512(Jwk<Public<Es512>>),

    Rs256(Jwk<Public<Rs256>>),

    Rs384(Jwk<Public<Rs384>>),

    Rs512(Jwk<Public<Rs512>>),

    Ps256(Jwk<Public<Ps256>>),

    Ps384(Jwk<Public<Ps384>>),

    Ps512(Jwk<Public<Ps512>>),

    Ed25519(Jwk<Public<Ed25519>>),

    #[cfg(feature = "ml-dsa")]
    MlDsa44(Jwk<Public<MlDsa44>>),

    #[cfg(feature = "ml-dsa")]
    MlDsa65(Jwk<Public<MlDsa65>>),

    #[cfg(feature = "ml-dsa")]
    MlDsa87(Jwk<Public<MlDsa87>>),
}

impl AnyBoundPublic {
    pub fn kid(&self) -> Option<&str> {
        match self {
            Self::Ed25519(key) => key.kid(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(key) => key.kid(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(key) => key.kid(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(key) => key.kid(),

            Self::Es256(key) => key.kid(),

            Self::Es384(key) => key.kid(),

            Self::Es512(key) => key.kid(),

            Self::Rs256(key) => key.kid(),

            Self::Rs384(key) => key.kid(),

            Self::Rs512(key) => key.kid(),

            Self::Ps256(key) => key.kid(),

            Self::Ps384(key) => key.kid(),

            Self::Ps512(key) => key.kid(),
        }
    }

    /// The algorithm it was bound to at run time: its variant.
    pub fn alg(&self) -> SigningAlgorithm {
        match self {
            Self::Es256(_) => Es256::ALG,

            Self::Es384(_) => Es384::ALG,

            Self::Es512(_) => Es512::ALG,

            Self::Rs256(_) => Rs256::ALG,

            Self::Rs384(_) => Rs384::ALG,

            Self::Rs512(_) => Rs512::ALG,

            Self::Ps256(_) => Ps256::ALG,

            Self::Ps384(_) => Ps384::ALG,

            Self::Ps512(_) => Ps512::ALG,

            Self::Ed25519(_) => Ed25519::ALG,

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(_) => MlDsa44::ALG,

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(_) => MlDsa65::ALG,

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(_) => MlDsa87::ALG,
        }
    }

    /// As [`Jwk::thumbprint`] of the key it holds.
    pub fn thumbprint(&self) -> Thumbprint {
        match self {
            Self::Es256(key) => key.thumbprint(),

            Self::Es384(key) => key.thumbprint(),

            Self::Es512(key) => key.thumbprint(),

            Self::Rs256(key) => key.thumbprint(),

            Self::Rs384(key) => key.thumbprint(),

            Self::Rs512(key) => key.thumbprint(),

            Self::Ps256(key) => key.thumbprint(),

            Self::Ps384(key) => key.thumbprint(),

            Self::Ps512(key) => key.thumbprint(),

            Self::Ed25519(key) => key.thumbprint(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(key) => key.thumbprint(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(key) => key.thumbprint(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(key) => key.thumbprint(),
        }
    }

    /// As [`Jwk::to_public_json`] of the key it holds: its JWK, to publish.
    pub fn to_public_json(&self) -> String {
        match self {
            Self::Es256(key) => key.to_public_json(),

            Self::Es384(key) => key.to_public_json(),

            Self::Es512(key) => key.to_public_json(),

            Self::Rs256(key) => key.to_public_json(),

            Self::Rs384(key) => key.to_public_json(),

            Self::Rs512(key) => key.to_public_json(),

            Self::Ps256(key) => key.to_public_json(),

            Self::Ps384(key) => key.to_public_json(),

            Self::Ps512(key) => key.to_public_json(),

            Self::Ed25519(key) => key.to_public_json(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(key) => key.to_public_json(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(key) => key.to_public_json(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(key) => key.to_public_json(),
        }
    }
}
