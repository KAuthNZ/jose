use std::fmt;

/// Why a value is not a `jti` (JWT ID, RFC 7519 §4.1.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JtiErrors {
    /// An empty string.
    Empty,

    /// Not a JSON string.
    WrongType,
}

impl fmt::Display for JtiErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "`jti` is empty",

            Self::WrongType => "`jti` is not a JSON string",
        })
    }
}

impl std::error::Error for JtiErrors {}
