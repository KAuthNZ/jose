use std::fmt;

/// `cty` as it came. Whether it is the one you asked for is decided when verifying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtyErrors {
    /// Not a string.
    Invalid,
}

impl fmt::Display for CtyErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "`cty` is not a string",
        })
    }
}

impl std::error::Error for CtyErrors {}
