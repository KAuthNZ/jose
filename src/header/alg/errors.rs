use std::fmt;

/// `alg` as it came. Whether it is the one of your key is decided when verifying, not here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgErrors {
    Missing,

    /// Not a string.
    Invalid,

    /// Not the name of a signing algorithm this library knows, `none` included.
    Unsupported,
}

impl fmt::Display for AlgErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "`alg` is missing",

            Self::Invalid => "`alg` is not a string",

            Self::Unsupported => "`alg` is not supported",
        })
    }
}

impl std::error::Error for AlgErrors {}
