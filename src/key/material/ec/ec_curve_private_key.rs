use ecdsa::SigningKey;

use ecdsa::EcdsaCurve;

use zeroize::Zeroizing;

use elliptic_curve::PublicKey;

use elliptic_curve::SecretKey;

use elliptic_curve::FieldBytes;

use elliptic_curve::CurveArithmetic;

use super::errors::EcCurveErrors;

use super::super::duplicate::Duplicate;

use super::super::public_side::PublicSide;

use super::ec_curve_public_key::EcCurvePublicKey;

/// A private key of curve `C` as the backend signs with it: `d` with its public key, computed once
/// when the key is made and checked to be the one it came with. Both share `C`, so they can't be
/// of different curves.
///
/// `pub` for the same reason as [`EcCurvePublicKey`]. Without `Debug` on purpose: `d` is never
/// printed. Not `Clone` either: copied only by `Duplicate`, each copy wiped on drop.
pub struct EcCurvePrivateKey<C>
where
    C: EcdsaCurve + CurveArithmetic,
{
    signing: SigningKey<C>,
}

impl<C> EcCurvePrivateKey<C>
where
    C: EcdsaCurve + CurveArithmetic,
{
    /// A scalar with the point it came with, refused unless the scalar is from 1 to the order
    /// minus 1, the point is on the curve, and the point is the public key of the scalar.
    pub(crate) fn from_bytes(
        x: &FieldBytes<C>,
        y: &FieldBytes<C>,
        d: &FieldBytes<C>,
    ) -> Result<Self, EcCurveErrors> {
        let public = EcCurvePublicKey::<C>::from_coordinates(x, y)?;

        let d = SecretKey::<C>::from_bytes(d).map_err(|_| EcCurveErrors::InvalidSecret)?;

        let key = Self::from_secret(d);

        if key.public() != public {
            return Err(EcCurveErrors::KeyMismatch);
        }

        Ok(key)
    }

    /// A key from a secret the backend generated: its public key derived from it.
    pub(crate) fn from_secret(d: SecretKey<C>) -> Self {
        Self {
            signing: SigningKey::from(&d),
        }
    }

    /// The scalar, the full size of the field (RFC 7518 §6.2.2.1), wiped on drop.
    pub(crate) fn d(&self) -> Zeroizing<FieldBytes<C>> {
        Zeroizing::new(self.signing.to_bytes())
    }

    /// The key of the backend, for whoever signs with it: this type only keeps it valid.
    pub(crate) fn signing_key(&self) -> &SigningKey<C> {
        &self.signing
    }
}

impl<C> Duplicate for EcCurvePrivateKey<C>
where
    C: EcdsaCurve + CurveArithmetic,
{
    fn duplicate(&self) -> Self {
        Self {
            signing: self.signing.clone(),
        }
    }
}

/// The same key without `d`.
impl<C> PublicSide for EcCurvePrivateKey<C>
where
    C: EcdsaCurve + CurveArithmetic,
{
    type Public = EcCurvePublicKey<C>;

    fn public(&self) -> EcCurvePublicKey<C> {
        EcCurvePublicKey::from_backend(PublicKey::from(self.signing.verifying_key()))
    }
}
