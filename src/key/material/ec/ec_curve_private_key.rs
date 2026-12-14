use ecdsa::SigningKey;

use zeroize::Zeroizing;

use elliptic_curve::PublicKey;

use elliptic_curve::SecretKey;

use elliptic_curve::FieldBytes;

use super::errors::EcCurveErrors;

use super::named_curve::NamedCurve;

use super::super::duplicate::Duplicate;

use super::super::public_side::PublicSide;

use super::ec_curve_public_key::EcCurvePublicKey;

#[cfg(feature = "aws-lc-rs")]
use aws_lc_rs::signature::EcdsaKeyPair;

/// A private key of curve `C` as the backend signs with it: `d` with its public key, computed once
/// when the key is made and checked to be the one it came with. Both share `C`, so they can't be
/// of different curves. With aws-lc, also kept as aws-lc signs with it, handed to it once.
///
/// `pub` for the same reason as [`EcCurvePublicKey`]. Without `Debug` on purpose: `d` is never
/// printed. Not `Clone` either: copied only by `Duplicate`, each copy wiped on drop.
pub struct EcCurvePrivateKey<C>
where
    C: NamedCurve,
{
    signing: SigningKey<C>,

    public: EcCurvePublicKey<C>,

    #[cfg(feature = "aws-lc-rs")]
    aws_lc: EcdsaKeyPair,
}

impl<C> EcCurvePrivateKey<C>
where
    C: NamedCurve,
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

        let key = Self::from_secret(d)?;

        if key.public != public {
            return Err(EcCurveErrors::KeyMismatch);
        }

        Ok(key)
    }

    /// A key from a secret the backend generated: its public key derived from it.
    pub(crate) fn from_secret(d: SecretKey<C>) -> Result<Self, EcCurveErrors> {
        let signing = SigningKey::from(&d);

        let public = EcCurvePublicKey::from_backend(PublicKey::from(signing.verifying_key()))?;

        #[cfg(feature = "aws-lc-rs")]
        let aws_lc = EcdsaKeyPair::from_private_key_and_public_key(
            C::SIGNING,
            &Zeroizing::new(signing.to_bytes()),
            &public.uncompressed(),
        )
        .map_err(|_| EcCurveErrors::KeyMismatch)?;

        Ok(Self {
            signing,
            public,

            #[cfg(feature = "aws-lc-rs")]
            aws_lc,
        })
    }

    /// The scalar, the full size of the field (RFC 7518 §6.2.2.1), wiped on drop.
    pub(crate) fn d(&self) -> Zeroizing<FieldBytes<C>> {
        Zeroizing::new(self.signing.to_bytes())
    }

    /// The key of the backend, for whoever signs with it: this type only keeps it valid.
    #[cfg(feature = "rust_crypto")]
    pub(crate) fn signing_key(&self) -> &SigningKey<C> {
        &self.signing
    }

    /// The key as aws-lc signs with it, for whoever signs with it.
    #[cfg(feature = "aws-lc-rs")]
    pub(crate) fn aws_lc(&self) -> &EcdsaKeyPair {
        &self.aws_lc
    }
}

impl<C> Duplicate for EcCurvePrivateKey<C>
where
    C: NamedCurve,
{
    fn duplicate(&self) -> Self {
        Self {
            signing: self.signing.clone(),
            public: self.public.clone(),

            #[cfg(feature = "aws-lc-rs")]
            aws_lc: self.aws_lc.clone(),
        }
    }
}

/// The same key without `d`.
impl<C> PublicSide for EcCurvePrivateKey<C>
where
    C: NamedCurve,
{
    type Public = EcCurvePublicKey<C>;

    fn public(&self) -> EcCurvePublicKey<C> {
        self.public.clone()
    }
}
