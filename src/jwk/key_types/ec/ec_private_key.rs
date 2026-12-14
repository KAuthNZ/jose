use p256::NistP256;

use p384::NistP384;

use p521::NistP521;

use ecdsa::EcdsaCurve;

use elliptic_curve::CurveArithmetic;

use crate::jwa::Curve;

use super::decoding;

use super::curve::ec_curve;

use super::errors::EcErrors;

use super::ec_public_key::EcPublicKey;

use crate::key::material::Duplicate;

use crate::key::material::PublicSide;

use crate::key::material::EcCurvePrivateKey;

use super::super::classification::ClassificationErrors;

/// The private key of an EC JWK (RFC 7518 §6.2.2), with its public key: each curve keeps both,
/// so they can't be of different curves.
///
/// Without `Debug` on purpose: `d` is never printed. Not `Clone` either: copied only by
/// `Duplicate`, each copy wiped on drop.
pub enum EcPrivateKey {
    P256(EcCurvePrivateKey<NistP256>),

    P384(EcCurvePrivateKey<NistP384>),

    P521(EcCurvePrivateKey<NistP521>),
}

impl EcPrivateKey {
    /// `crv`, `x`, `y` and `d` as they came in the JWK.
    pub(in crate::jwk) fn read(
        crv: &str,
        x: &str,
        y: &str,
        d: &str,
    ) -> Result<Self, ClassificationErrors> {
        Ok(match ec_curve(crv)? {
            Curve::P256 => Self::P256(on_curve(x, y, d)?),

            Curve::P384 => Self::P384(on_curve(x, y, d)?),

            Curve::P521 => Self::P521(on_curve(x, y, d)?),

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

    /// The same key without `d`.
    pub(crate) fn public(&self) -> EcPublicKey {
        match self {
            Self::P256(key) => EcPublicKey::P256(key.public()),

            Self::P384(key) => EcPublicKey::P384(key.public()),

            Self::P521(key) => EcPublicKey::P521(key.public()),
        }
    }
}

/// `x`, `y` and `d` as they came in the JWK, as a key of `C`.
fn on_curve<C>(x: &str, y: &str, d: &str) -> Result<EcCurvePrivateKey<C>, ClassificationErrors>
where
    C: EcdsaCurve + CurveArithmetic,
{
    let x = decoding::coordinate::<C>(x, "x")?;

    let y = decoding::coordinate::<C>(y, "y")?;

    let d = decoding::d::<C>(d)?;

    Ok(EcCurvePrivateKey::from_bytes(&x, &y, &d)?)
}

impl Duplicate for EcPrivateKey {
    fn duplicate(&self) -> Self {
        match self {
            Self::P256(key) => Self::P256(key.duplicate()),

            Self::P384(key) => Self::P384(key.duplicate()),

            Self::P521(key) => Self::P521(key.duplicate()),
        }
    }
}
