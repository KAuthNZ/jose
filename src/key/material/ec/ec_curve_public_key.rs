use elliptic_curve::PublicKey;

use elliptic_curve::FieldBytes;

use elliptic_curve::point::AffineCoordinates;

use super::errors::EcCurveErrors;

use super::named_curve::NamedCurve;

#[cfg(feature = "aws-lc-rs")]
use aws_lc_rs::signature::ParsedPublicKey;

#[cfg(feature = "aws-lc-rs")]
use aws_lc_rs::signature::UnparsedPublicKey;

/// A point of curve `C`, checked to be on it: what a key bound to the algorithm of `C` verifies
/// with. `C` is fixed by the type, so a key of one curve can't be held as another. With aws-lc,
/// the point is also kept as aws-lc verifies with it, parsed once.
///
/// `pub` in a module that can't be named from outside the crate: a bound key holds it.
#[derive(Debug, Clone)]
pub struct EcCurvePublicKey<C>
where
    C: NamedCurve,
{
    key: PublicKey<C>,

    #[cfg(feature = "aws-lc-rs")]
    aws_lc: ParsedPublicKey,
}

impl<C> EcCurvePublicKey<C>
where
    C: NamedCurve,
{
    /// The affine coordinates of a point, each the size of the field, refused unless the point
    /// is on the curve.
    pub(crate) fn from_coordinates(
        x: &FieldBytes<C>,
        y: &FieldBytes<C>,
    ) -> Result<Self, EcCurveErrors> {
        // `from_coordinates` refuses a coordinate at or above the prime, and a point that doesn't
        // satisfy the equation of the curve. The identity has no `(x, y)`, so it can't be written.
        let point = C::AffinePoint::from_coordinates(x, y)
            .into_option()
            .ok_or(EcCurveErrors::NotOnCurve)?;

        let key = PublicKey::from_affine(point).map_err(|_| EcCurveErrors::NotOnCurve)?;

        Self::from_backend(key)
    }

    /// One the private key already holds, checked when it was made.
    pub(super) fn from_backend(key: PublicKey<C>) -> Result<Self, EcCurveErrors> {
        #[cfg(feature = "aws-lc-rs")]
        let aws_lc = UnparsedPublicKey::new(C::VERIFYING, Self::uncompressed_of(&key))
            .parse()
            .map_err(|_| EcCurveErrors::NotOnCurve)?;

        Ok(Self {
            key,

            #[cfg(feature = "aws-lc-rs")]
            aws_lc,
        })
    }

    /// The affine `x`, the full size of the field: a field element, never a trimmed integer.
    pub(crate) fn x(&self) -> FieldBytes<C> {
        self.key.as_affine().x()
    }

    /// The affine `y`, the same.
    pub(crate) fn y(&self) -> FieldBytes<C> {
        self.key.as_affine().y()
    }

    /// The key of the backend, for whoever verifies with it: this type only keeps it valid.
    #[cfg(feature = "rust_crypto")]
    pub(crate) fn public_key(&self) -> &PublicKey<C> {
        &self.key
    }

    /// The key as aws-lc verifies with it, for whoever verifies with it.
    #[cfg(feature = "aws-lc-rs")]
    pub(crate) fn aws_lc(&self) -> &ParsedPublicKey {
        &self.aws_lc
    }

    /// The point as aws-lc reads it, uncompressed (SEC 1 §2.3.3): `0x04‖x‖y`.
    #[cfg(feature = "aws-lc-rs")]
    pub(super) fn uncompressed(&self) -> Vec<u8> {
        Self::uncompressed_of(&self.key)
    }

    #[cfg(feature = "aws-lc-rs")]
    fn uncompressed_of(key: &PublicKey<C>) -> Vec<u8> {
        let point = key.as_affine();

        [&[0x04][..], &point.x()[..], &point.y()[..]].concat()
    }
}

/// Equal when their points are: what aws-lc keeps is parsed from the point.
impl<C> PartialEq for EcCurvePublicKey<C>
where
    C: NamedCurve,
{
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl<C> Eq for EcCurvePublicKey<C> where C: NamedCurve {}
