use std::fmt;

/// Why a value is not a `sub` (Subject, RFC 7519 §4.1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubErrors {
    /// An empty string.
    Empty,

    /// A `:` in it, and not a URI (RFC 7519 §2).
    NotAUri,

    /// Not a JSON string.
    WrongType,
}

impl fmt::Display for SubErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "`sub` is empty",

            Self::NotAUri => "`sub` has a `:` and is not a URI",

            Self::WrongType => "`sub` is not a JSON string",
        })
    }
}

impl std::error::Error for SubErrors {}
