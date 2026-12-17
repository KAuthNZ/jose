use crate::jwa::KeyType;

use crate::jwk::raw::KeyMembers;

use super::super::ec::EcPrivateKey;

use super::super::okp::OkpPrivateKey;

#[cfg(feature = "ml-dsa")]
use super::super::akp::AkpPrivateKey;

use crate::key::material::RsaPrivateKey;

use super::super::rsa::read_private;

use super::super::rsa::RsaPrivateKeyMembers;

use super::members::required;

use super::key_shape::KeyShape;

use super::members::nothing_left;

use super::errors::ClassificationErrors;

use super::any_public_key::AnyPublicKey;

use crate::key::material::Duplicate;

use crate::key::material::PublicSide;

use super::super::public_members::Publishes;

use super::super::public_members::PublicMembers;

/// A key read as private, of any family this library reads: every secret member its family
/// requires, checked to be the private key of its public members.
pub enum AnyPrivateKey {
    Ec(EcPrivateKey),

    Okp(OkpPrivateKey),

    Rsa(RsaPrivateKey),

    #[cfg(feature = "ml-dsa")]
    Akp(AkpPrivateKey),
}

impl AnyPrivateKey {
    /// Structure before material, as in [`AnyPublicKey::classify`].
    pub(in crate::jwk) fn classify(
        kty: &str,
        mut material: KeyMembers,
    ) -> Result<Self, ClassificationErrors> {
        match KeyType::from_name(kty).ok_or(ClassificationErrors::UnknownKty)? {
            KeyType::Ec => {
                let crv = required(&mut material, "crv")?;

                let x = required(&mut material, "x")?;

                let y = required(&mut material, "y")?;

                let d = required(&mut material, "d")?;

                nothing_left(&material)?;

                Ok(Self::Ec(EcPrivateKey::read(&crv, &x, &y, &d)?))
            }

            KeyType::Okp => {
                let crv = required(&mut material, "crv")?;

                let x = required(&mut material, "x")?;

                let d = required(&mut material, "d")?;

                nothing_left(&material)?;

                Ok(Self::Okp(OkpPrivateKey::read(&crv, &x, &d)?))
            }

            KeyType::Rsa => {
                let n = required(&mut material, "n")?;

                let e = required(&mut material, "e")?;

                let d = required(&mut material, "d")?;

                let p = required(&mut material, "p")?;

                let q = required(&mut material, "q")?;

                let dp = required(&mut material, "dp")?;

                let dq = required(&mut material, "dq")?;

                let qi = required(&mut material, "qi")?;

                nothing_left(&material)?;

                Ok(Self::Rsa(read_private(RsaPrivateKeyMembers {
                    n: &n,
                    e: &e,
                    d: &d,
                    p: &p,
                    q: &q,
                    dp: &dp,
                    dq: &dq,
                    qi: &qi,
                })?))
            }

            KeyType::Oct => Err(ClassificationErrors::SymmetricKty),

            #[cfg(feature = "ml-dsa")]
            KeyType::Akp => {
                let public = required(&mut material, "pub")?;

                let private = required(&mut material, "priv")?;

                nothing_left(&material)?;

                Ok(Self::Akp(AkpPrivateKey::read(&public, &private)?))
            }

            #[cfg(not(feature = "ml-dsa"))]
            KeyType::Akp => Err(ClassificationErrors::UnsupportedKty),
        }
    }

    pub(crate) fn shape(&self) -> KeyShape {
        match self {
            Self::Ec(key) => KeyShape::Ec(key.curve()),

            Self::Okp(key) => KeyShape::Okp(key.curve()),

            Self::Rsa(_) => KeyShape::Rsa,

            #[cfg(feature = "ml-dsa")]
            Self::Akp(key) => KeyShape::Akp {
                len: key.public_len(),
            },
        }
    }

    /// The same key without its secret members, e.g. to publish it in a JWKS.
    pub(crate) fn public(&self) -> AnyPublicKey {
        match self {
            Self::Ec(key) => AnyPublicKey::Ec(key.public()),

            Self::Okp(key) => AnyPublicKey::Okp(key.public()),

            Self::Rsa(key) => AnyPublicKey::Rsa(key.public()),

            #[cfg(feature = "ml-dsa")]
            Self::Akp(key) => AnyPublicKey::Akp(key.public()),
        }
    }
}

impl Duplicate for AnyPrivateKey {
    fn duplicate(&self) -> Self {
        match self {
            Self::Ec(key) => Self::Ec(key.duplicate()),

            Self::Okp(key) => Self::Okp(key.duplicate()),

            Self::Rsa(key) => Self::Rsa(key.duplicate()),

            #[cfg(feature = "ml-dsa")]
            Self::Akp(key) => Self::Akp(key.duplicate()),
        }
    }
}

/// The members of its public key.
impl Publishes for AnyPrivateKey {
    fn public_members(&self) -> PublicMembers {
        self.public().public_members()
    }
}
