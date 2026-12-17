use std::fmt;

/// Why a value is not an `aud` (Audience, RFC 7519 §4.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudErrors {
    /// An empty array, or an empty string as the value or as one of the values.
    Empty,

    /// A value with a `:` in it that is not a URI (RFC 7519 §2).
    NotAUri,

    /// Not a string nor an array of strings.
    WrongType,
}

impl fmt::Display for AudErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "`aud` is empty or holds an empty value",

            Self::NotAUri => "`aud` holds a value that has a `:` and is not a URI",

            Self::WrongType => "`aud` is not a string nor an array of strings",
        })
    }
}

impl std::error::Error for AudErrors {}
