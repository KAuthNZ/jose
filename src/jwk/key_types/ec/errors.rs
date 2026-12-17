use std::fmt;

/// Why an EC JWK was refused while its members were being read: how the key is written. What the
/// key is, once read, is said by `EcCurveErrors`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcErrors {
    /// A `crv` that is not registered.
    UnknownCurve,

    /// A `crv` registered for another `kty`, e.g. `Ed25519`.
    ForeignCurve,

    /// A `crv` registered for EC that this library doesn't read, e.g. `secp256k1`.
    UnsupportedCurve,

    /// A member that is not unpadded, canonical base64url (RFC 7515 §2).
    InvalidEncoding(&'static str),

    /// A coordinate or `d` not of the exact size of the curve (RFC 7518 §6.2.1.2, §6.2.2.1).
    InvalidLength(&'static str),
}

impl fmt::Display for EcErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownCurve => f.write_str("crv is not a registered curve"),

            Self::ForeignCurve => f.write_str("crv is a curve of another key type"),

            Self::UnsupportedCurve => f.write_str("crv is a curve this library doesn't read"),

            Self::InvalidEncoding(name) => write!(f, "{name} is not canonical base64url"),

            Self::InvalidLength(name) => write!(f, "{name} is not of the size of the curve"),
        }
    }
}

impl std::error::Error for EcErrors {}
