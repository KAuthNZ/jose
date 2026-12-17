use p256::NistP256;

use p384::NistP384;

use p521::NistP521;

use crate::jwa::Curve;

use super::decoding;

use super::curve::ec_curve;

use super::errors::EcErrors;

use crate::jwk::key_types::Publishes;

use crate::jwk::key_types::PublicMembers;

use crate::key::material::NamedCurve;

use crate::key::material::EcCurvePublicKey;

use super::super::classification::ClassificationErrors;

/// The public key of an EC JWK (RFC 7518 §6.2.1): a point of the curve, checked to be on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EcPublicKey {
    P256(EcCurvePublicKey<NistP256>),

    P384(EcCurvePublicKey<NistP384>),

    P521(EcCurvePublicKey<NistP521>),
}

impl EcPublicKey {
    /// `crv`, `x` and `y` as they came in the JWK.
    pub(in crate::jwk) fn read(crv: &str, x: &str, y: &str) -> Result<Self, ClassificationErrors> {
        Ok(match ec_curve(crv)? {
            Curve::P256 => Self::P256(on_curve(x, y)?),

            Curve::P384 => Self::P384(on_curve(x, y)?),

            Curve::P521 => Self::P521(on_curve(x, y)?),

            _ => return Err(EcErrors::UnsupportedCurve.into()),
        })
    }

    pub(crate) fn curve(&self) -> Curve {
        match self {
            Self::P256(_) => Curve::P256,

            Self::P384(_) => Curve::P384,

            Self::P521(_) => Curve::P521,
        }
    }
}

/// `x` and `y` as they came in the JWK, as a point of `C`.
fn on_curve<C>(x: &str, y: &str) -> Result<EcCurvePublicKey<C>, ClassificationErrors>
where
    C: NamedCurve,
{
    let x = decoding::coordinate::<C>(x, "x")?;

    let y = decoding::coordinate::<C>(y, "y")?;

    Ok(EcCurvePublicKey::from_coordinates(&x, &y)?)
}

impl Publishes for EcPublicKey {
    fn public_members(&self) -> PublicMembers {
        match self {
            Self::P256(key) => key.public_members(),

            Self::P384(key) => key.public_members(),

            Self::P521(key) => key.public_members(),
        }
    }
}
