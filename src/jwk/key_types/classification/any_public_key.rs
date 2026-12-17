use crate::jwa::KeyType;

use crate::jwk::raw::KeyMembers;

use super::super::ec::EcPublicKey;

use super::super::okp::OkpPublicKey;

#[cfg(feature = "ml-dsa")]
use super::super::akp::AkpPublicKey;

use crate::key::material::RsaPublicKey;

use super::super::rsa::read_public;

use super::members::required;

use super::members::no_secret;

use super::key_shape::KeyShape;

use super::members::nothing_left;

use super::errors::ClassificationErrors;

use super::super::public_members::Publishes;

use super::super::public_members::PublicMembers;

/// A key read as public, of any family this library reads. With [`AnyPrivateKey`], the one
/// place that matches `kty` to a family: a new family is a variant here and nothing else changes.
///
/// [`AnyPrivateKey`]: super::AnyPrivateKey
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnyPublicKey {
    Ec(EcPublicKey),

    Okp(OkpPublicKey),

    Rsa(RsaPublicKey),

    #[cfg(feature = "ml-dsa")]
    Akp(AkpPublicKey),
}

impl AnyPublicKey {
    /// Structure before material: a secret, an unknown `kty`, a missing or foreign member each
    /// refuse the key before any of its values is decoded.
    pub(in crate::jwk) fn classify(
        kty: &str,
        mut material: KeyMembers,
    ) -> Result<Self, ClassificationErrors> {
        no_secret(&material)?;

        match KeyType::from_name(kty).ok_or(ClassificationErrors::UnknownKty)? {
            KeyType::Ec => {
                let crv = required(&mut material, "crv")?;

                let x = required(&mut material, "x")?;

                let y = required(&mut material, "y")?;

                nothing_left(&material)?;

                Ok(Self::Ec(EcPublicKey::read(&crv, &x, &y)?))
            }

            KeyType::Okp => {
                let crv = required(&mut material, "crv")?;

                let x = required(&mut material, "x")?;

                nothing_left(&material)?;

                Ok(Self::Okp(OkpPublicKey::read(&crv, &x)?))
            }

            KeyType::Rsa => {
                let n = required(&mut material, "n")?;

                let e = required(&mut material, "e")?;

                nothing_left(&material)?;

                Ok(Self::Rsa(read_public(&n, &e)?))
            }

            KeyType::Oct => Err(ClassificationErrors::NoPublicSide),

            #[cfg(feature = "ml-dsa")]
            KeyType::Akp => {
                let public = required(&mut material, "pub")?;

                nothing_left(&material)?;

                Ok(Self::Akp(AkpPublicKey::read(&public)?))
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
}

/// What an unbound public JWK writes: the members of whichever family it is.
impl Publishes for AnyPublicKey {
    fn public_members(&self) -> PublicMembers {
        match self {
            Self::Ec(key) => key.public_members(),

            Self::Okp(key) => key.public_members(),

            Self::Rsa(key) => key.public_members(),

            #[cfg(feature = "ml-dsa")]
            Self::Akp(key) => key.public_members(),
        }
    }
}
