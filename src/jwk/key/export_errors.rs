use std::fmt;

/// Why a key was not written as a private JWK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportErrors {
    /// A member of the key could not be written: of an RSA key of more than two primes, whose
    /// `oth` is not written (RFC 7518 §6.3.2.7), or one without its CRT members; or of a length
    /// base64url refuses.
    Members,

    /// The length of its JSON doesn't fit in `usize`.
    TooLong,

    /// A member of the key with a byte outside the base64url alphabet (RFC 4648 §5): written
    /// unescaped, it could end its string.
    NotPlain,
}

impl fmt::Display for ExportErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Members => f.write_str("a member of the key could not be written"),

            Self::TooLong => f.write_str("the JSON of the key is too long"),

            Self::NotPlain => f.write_str("a member of the key is outside the base64url alphabet"),
        }
    }
}

impl std::error::Error for ExportErrors {}
