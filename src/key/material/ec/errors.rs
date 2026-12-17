use std::fmt;

/// Why the material of a key of P-256, P-384 or P-521 was refused: what the key is, whatever it
/// was written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcCurveErrors {
    /// A coordinate at or above the prime of the field, or a point that is not on the curve.
    NotOnCurve,

    /// A private key that is 0 or not below the order of the group.
    InvalidSecret,

    /// A private key whose public key is not the point it came with.
    KeyMismatch,
}

impl fmt::Display for EcCurveErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotOnCurve => "the public key is not a point of the curve",

            Self::InvalidSecret => "the private key is not a valid scalar of the curve",

            Self::KeyMismatch => "the private key is not the one of the public key",
        })
    }
}

impl std::error::Error for EcCurveErrors {}
