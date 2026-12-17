use std::fmt;

/// Why a value is not an `iss` (Issuer, RFC 7519 §4.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssErrors {
    /// An empty string.
    Empty,

    /// A `:` in it, and not a URI (RFC 7519 §2).
    NotAUri,

    /// Not a JSON string.
    WrongType,
}

impl fmt::Display for IssErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "`iss` is empty",

            Self::NotAUri => "`iss` has a `:` and is not a URI",

            Self::WrongType => "`iss` is not a JSON string",
        })
    }
}

impl std::error::Error for IssErrors {}
