use std::fmt;

/// Why an oct JWK was refused while `k` was being read: how the key is written. What the key
/// is, once read, is said by `OctKeyErrors`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OctErrors {
    /// A `k` that is not unpadded, canonical base64url (RFC 7515 §2).
    InvalidEncoding,
}

impl fmt::Display for OctErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEncoding => f.write_str("k is not canonical base64url"),
        }
    }
}

impl std::error::Error for OctErrors {}
