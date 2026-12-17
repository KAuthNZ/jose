use std::fmt;

use super::claim_name::ClaimName;

/// The extra claims of a JWT being issued: any that is not one of RFC 7519 §4.1. Signing only:
/// those of a token received are kept as they came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtraClaimErrors {
    EmptyName,

    /// `null`: a claim with no value is no claim, and this crate reads one as absent.
    Null(ClaimName),

    /// Nested deeper than this crate reads back.
    TooDeep(ClaimName),

    /// Names must be unique (RFC 7519 §4).
    Duplicate(ClaimName),

    /// One of RFC 7519 §4.1, which have their own types.
    Registered(ClaimName),

    /// A byte other than visible ASCII: a control character, one that hides or reorders text
    /// (`U+202E` shows `pxe` as `exp`), a space, or a letter that looks like another.
    CharNotAllowedInName(ClaimName),
}

impl fmt::Display for ExtraClaimErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyName => f.write_str("empty claim name"),

            Self::Null(name) => write!(f, "{name} is null"),

            Self::TooDeep(name) => write!(f, "{name} is nested too deep"),

            Self::Duplicate(name) => write!(f, "{name} set twice"),

            Self::Registered(name) => write!(f, "{name} is registered, not an extra claim"),

            Self::CharNotAllowedInName(name) => write!(f, "{name} is not visible ASCII"),
        }
    }
}

impl std::error::Error for ExtraClaimErrors {}
