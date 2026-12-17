use std::fmt;

/// Why an OKP JWK was refused while its members were being read: how the key is written. What
/// the key is, once read, is said by the error of its curve, e.g. `Ed25519Errors`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OkpErrors {
    /// A `crv` that is not registered.
    UnknownCurve,

    /// A `crv` registered for another `kty`, e.g. `P-256`.
    ForeignCurve,

    /// A `crv` registered for OKP that this library doesn't read, e.g. `X25519`.
    UnsupportedCurve,

    /// A member that is not unpadded, canonical base64url (RFC 7515 §2).
    InvalidEncoding(&'static str),

    /// `x` or `d` not of the exact size of the curve (RFC 8032 §5.1.5).
    InvalidLength(&'static str),
}

impl fmt::Display for OkpErrors {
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

impl std::error::Error for OkpErrors {}
