use std::fmt;

/// Why an AKP JWK was refused for how its key is written: the encoding of its members, when read,
/// and the length of `priv`, when bound to the algorithm that gives it. Which algorithms take
/// its `pub` is decided by fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AkpErrors {
    /// A member that is not unpadded, canonical base64url (RFC 7515 §2).
    InvalidEncoding(&'static str),

    /// `priv` not of the length its algorithm gives it: for ML-DSA, the 32 bytes of a seed (RFC
    /// 9964 §4, §7.3). Judged when bound, since the algorithm is what says it.
    InvalidLength(&'static str),
}

impl fmt::Display for AkpErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEncoding(name) => write!(f, "{name} is not canonical base64url"),

            Self::InvalidLength(name) => write!(f, "{name} is not of the length of its algorithm"),
        }
    }
}

impl std::error::Error for AkpErrors {}
