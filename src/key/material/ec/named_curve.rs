use p256::NistP256;

use p384::NistP384;

use p521::NistP521;

use ecdsa::EcdsaCurve;

use elliptic_curve::CurveArithmetic;

use crate::jwa::Curve;

#[cfg(feature = "aws-lc-rs")]
use aws_lc_rs::signature::EcdsaSigningAlgorithm;

#[cfg(feature = "aws-lc-rs")]
use aws_lc_rs::signature::EcdsaVerificationAlgorithm;

/// The registered name of a curve of the backend: what a key of it writes as `crv`.
///
/// `pub` in a module that can't be named from outside the crate, as the keys of curve `C`.
pub trait NamedCurve: EcdsaCurve + CurveArithmetic {
    const CURVE: Curve;

    /// What aws-lc signs with on this curve: the hash RFC 7518 §3.4 pairs with it, and `R‖S`,
    /// each the size of the field.
    #[cfg(feature = "aws-lc-rs")]
    const SIGNING: &'static EcdsaSigningAlgorithm;

    /// What aws-lc verifies with on this curve, the same.
    #[cfg(feature = "aws-lc-rs")]
    const VERIFYING: &'static EcdsaVerificationAlgorithm;
}

impl NamedCurve for NistP256 {
    const CURVE: Curve = Curve::P256;

    #[cfg(feature = "aws-lc-rs")]
    const SIGNING: &'static EcdsaSigningAlgorithm =
        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING;

    #[cfg(feature = "aws-lc-rs")]
    const VERIFYING: &'static EcdsaVerificationAlgorithm =
        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED;
}

impl NamedCurve for NistP384 {
    const CURVE: Curve = Curve::P384;

    #[cfg(feature = "aws-lc-rs")]
    const SIGNING: &'static EcdsaSigningAlgorithm =
        &aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED_SIGNING;

    #[cfg(feature = "aws-lc-rs")]
    const VERIFYING: &'static EcdsaVerificationAlgorithm =
        &aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED;
}

impl NamedCurve for NistP521 {
    const CURVE: Curve = Curve::P521;

    #[cfg(feature = "aws-lc-rs")]
    const SIGNING: &'static EcdsaSigningAlgorithm =
        &aws_lc_rs::signature::ECDSA_P521_SHA512_FIXED_SIGNING;

    #[cfg(feature = "aws-lc-rs")]
    const VERIFYING: &'static EcdsaVerificationAlgorithm =
        &aws_lc_rs::signature::ECDSA_P521_SHA512_FIXED;
}
