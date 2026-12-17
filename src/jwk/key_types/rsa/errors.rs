use std::fmt;

/// Why an RSA JWK was refused while its members were being read: how the key is written. What
/// the key is, once read, is said by `RsaKeyErrors`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaErrors {
    /// A member that is not unpadded, canonical base64url (RFC 7515 §2).
    InvalidEncoding(&'static str),

    /// A member that is empty, zero, or has a leading zero byte: not a Base64urlUInt of a
    /// positive number (RFC 7518 §2).
    InvalidInteger(&'static str),
}

impl fmt::Display for RsaErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEncoding(name) => write!(f, "{name} is not canonical base64url"),

            Self::InvalidInteger(name) => write!(f, "{name} is not a positive Base64urlUInt"),
        }
    }
}

impl std::error::Error for RsaErrors {}
