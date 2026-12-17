use std::fmt;

/// Why the header received is not the one required: what `typ`, `cty` and `extensions` ask of it,
/// checked in their own step, before the key. No variant carries text from the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderRequirementErrors {
    /// `typ` was asked for and the token has none.
    TypMissing,

    /// Not the `typ` asked for, with or without `application/`, whatever the case
    /// (RFC 7515 §4.1.9).
    TypMismatch,

    /// `cty` was asked for and the token has none.
    CtyMissing,

    /// Not the `cty` asked for, with or without `application/`, whatever the case
    /// (RFC 7515 §4.1.10).
    CtyMismatch,

    /// `crit` lists an extension that is neither `b64`, the one this crate processes, nor one of
    /// the `Extensions` given (RFC 7515 §4.1.11).
    CritNotUnderstood,
}

impl fmt::Display for HeaderRequirementErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TypMissing => "`typ` is missing",

            Self::TypMismatch => "`typ` is not the expected one",

            Self::CtyMissing => "`cty` is missing",

            Self::CtyMismatch => "`cty` is not the expected one",

            Self::CritNotUnderstood => "`crit` lists an extension that is not understood",
        })
    }
}

impl std::error::Error for HeaderRequirementErrors {}
