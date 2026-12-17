use std::fmt;

/// The names of the custom parameters a caller puts in the protected header. Signing only: the
/// names are the caller's own `&'static str`, so they can be carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtraParamErrors {
    EmptyName,

    /// Registered for JWS, JWE or JWA, or `b64`, which the serialization writes.
    Reserved(&'static str),

    /// Names must be unique (RFC 7515 §4).
    Duplicate(&'static str),

    /// A character other than visible ASCII: a control character, one that hides or reorders
    /// text, a space, or a letter that looks like another (see `is_visible_ascii`).
    CharNotAllowedInName(&'static str),
}

impl fmt::Display for ExtraParamErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyName => f.write_str("empty header parameter name"),

            Self::Reserved(name) => write!(f, "`{name}` is reserved, not a custom parameter"),

            Self::Duplicate(name) => write!(f, "`{name}` header parameter set twice"),

            Self::CharNotAllowedInName(name) => {
                write!(f, "header parameter name {name:?} is not visible ASCII")
            }
        }
    }
}

impl std::error::Error for ExtraParamErrors {}
