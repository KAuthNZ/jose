use zeroize::Zeroizing;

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

use crate::key::Private;

use crate::jwk::Thumbprint;

use crate::jwa::SigningAlgorithm;

use crate::jwk::key::ExportErrors;

use crate::jwk::key_types::Publishes;

use crate::jwa::TypedSigningAlgorithm;

use crate::jwk::key_types::PublicMembers;

use super::any_bound_public::AnyBoundPublic;

/// A private JWK bound to an algorithm chosen at run time, as [`AnyBoundPublic`].
///
/// [`AnyBoundPublic`]: super::AnyBoundPublic
pub enum AnyBoundPrivate {
    Es256(Jwk<Private<Es256>>),

    Es384(Jwk<Private<Es384>>),

    Es512(Jwk<Private<Es512>>),

    Rs256(Jwk<Private<Rs256>>),

    Rs384(Jwk<Private<Rs384>>),

    Rs512(Jwk<Private<Rs512>>),

    Ps256(Jwk<Private<Ps256>>),

    Ps384(Jwk<Private<Ps384>>),

    Ps512(Jwk<Private<Ps512>>),

    Ed25519(Jwk<Private<Ed25519>>),

    #[cfg(feature = "ml-dsa")]
    MlDsa44(Jwk<Private<MlDsa44>>),

    #[cfg(feature = "ml-dsa")]
    MlDsa65(Jwk<Private<MlDsa65>>),

    #[cfg(feature = "ml-dsa")]
    MlDsa87(Jwk<Private<MlDsa87>>),
}

impl AnyBoundPrivate {
    pub fn kid(&self) -> Option<&str> {
        match self {
            Self::Es256(key) => key.kid(),

            Self::Es384(key) => key.kid(),

            Self::Es512(key) => key.kid(),

            Self::Rs256(key) => key.kid(),

            Self::Rs384(key) => key.kid(),

            Self::Rs512(key) => key.kid(),

            Self::Ps256(key) => key.kid(),

            Self::Ps384(key) => key.kid(),

            Self::Ps512(key) => key.kid(),

            Self::Ed25519(key) => key.kid(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(key) => key.kid(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(key) => key.kid(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(key) => key.kid(),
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

    /// The public key of this one, bound to the same algorithm.
    pub fn public(&self) -> AnyBoundPublic {
        match self {
            Self::Ed25519(key) => AnyBoundPublic::Ed25519(key.public()),

            Self::Es256(key) => AnyBoundPublic::Es256(key.public()),

            Self::Es384(key) => AnyBoundPublic::Es384(key.public()),

            Self::Es512(key) => AnyBoundPublic::Es512(key.public()),

            Self::Rs256(key) => AnyBoundPublic::Rs256(key.public()),

            Self::Rs384(key) => AnyBoundPublic::Rs384(key.public()),

            Self::Rs512(key) => AnyBoundPublic::Rs512(key.public()),

            Self::Ps256(key) => AnyBoundPublic::Ps256(key.public()),

            Self::Ps384(key) => AnyBoundPublic::Ps384(key.public()),

            Self::Ps512(key) => AnyBoundPublic::Ps512(key.public()),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(key) => AnyBoundPublic::MlDsa44(key.public()),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(key) => AnyBoundPublic::MlDsa65(key.public()),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(key) => AnyBoundPublic::MlDsa87(key.public()),
        }
    }

    /// As [`Jwk::thumbprint`] of the key it holds: the one of its public key.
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

    /// As [`Jwk::to_public_json`] of the key it holds: the JWK of its public key, to publish.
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

    /// Its private JWK, as [`Jwk::into_private_json`] of the key it holds: the algorithm chosen at
    /// run time is the one written as its `alg`. It takes the key.
    ///
    /// ```
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// use kauthnz_jose::key::Private;
    ///
    /// use kauthnz_jose::jwa::SigningAlgorithm;
    ///
    /// let signer = Jwk::<Private>::generate_expected(SigningAlgorithm::Es256)?;
    ///
    /// let json = signer.into_private_json()?;
    ///
    /// assert!(json.contains(r#""alg":"ES256""#));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn into_private_json(self) -> Result<Zeroizing<String>, ExportErrors> {
        match self {
            Self::Es256(key) => key.into_private_json(),

            Self::Es384(key) => key.into_private_json(),

            Self::Es512(key) => key.into_private_json(),

            Self::Rs256(key) => key.into_private_json(),

            Self::Rs384(key) => key.into_private_json(),

            Self::Rs512(key) => key.into_private_json(),

            Self::Ps256(key) => key.into_private_json(),

            Self::Ps384(key) => key.into_private_json(),

            Self::Ps512(key) => key.into_private_json(),

            Self::Ed25519(key) => key.into_private_json(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(key) => key.into_private_json(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(key) => key.into_private_json(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(key) => key.into_private_json(),
        }
    }
}

/// What the key it holds publishes: the `jwk` a header carries when it signs embedding it (RFC 7515
/// §4.1.3).
impl Publishes for AnyBoundPrivate {
    fn public_members(&self) -> PublicMembers {
        match self {
            Self::Es256(jwk) => jwk.key().public_members(),

            Self::Es384(jwk) => jwk.key().public_members(),

            Self::Es512(jwk) => jwk.key().public_members(),

            Self::Rs256(jwk) => jwk.key().public_members(),

            Self::Rs384(jwk) => jwk.key().public_members(),

            Self::Rs512(jwk) => jwk.key().public_members(),

            Self::Ps256(jwk) => jwk.key().public_members(),

            Self::Ps384(jwk) => jwk.key().public_members(),

            Self::Ps512(jwk) => jwk.key().public_members(),

            Self::Ed25519(jwk) => jwk.key().public_members(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(jwk) => jwk.key().public_members(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(jwk) => jwk.key().public_members(),

            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(jwk) => jwk.key().public_members(),
        }
    }
}
