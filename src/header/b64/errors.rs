use std::fmt;

/// `b64` as it came (RFC 7797). Whether it fits the serialization you chose is decided there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum B64Errors {
    /// Not a boolean.
    Invalid,

    /// `b64: false` without `b64` in `crit` (RFC 7797 §6). `true` may come without it: it is
    /// what no `b64` means.
    WithoutCrit,
}

impl fmt::Display for B64Errors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "`b64` is not a boolean",

            Self::WithoutCrit => "`b64` is false but `crit` does not list it",
        })
    }
}

impl std::error::Error for B64Errors {}
