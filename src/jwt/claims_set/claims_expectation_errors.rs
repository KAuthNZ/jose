use std::fmt;

use crate::jwt::NumericDateErrors;

/// Why the claims of a token are not what you expected, said for the first claim that is not, in
/// the order of RFC 7519 §4.1. No variant carries text from the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimsExpectationErrors {
    /// You expect an `iss` and the token carries none.
    IssMissing,

    IssMismatch,

    /// The token carries an `iss` and you expect none: who issued it is never left unchecked.
    IssNotExpected,

    /// You expect a `sub` and the token carries none.
    SubMissing,

    SubMismatch,

    /// You expect an `aud` and the token carries none.
    AudMissing,

    /// None of the names in its `aud` is one of yours.
    AudMismatch,

    /// The token carries an `aud` and you gave no name of yours, so it can't be told it is for you
    /// (RFC 7519 §4.1.3).
    AudNotExpected,

    /// The instant it is judged at is not before its `exp` and the leeway after it
    /// (RFC 7519 §4.1.4).
    Expired,

    /// The instant it is judged at, and the leeway after it, are before its `nbf`
    /// (RFC 7519 §4.1.5).
    NotYetValid,

    /// The clock of the system, asked for the instant because none was given, is before the epoch
    /// or after 9999.
    Clock(NumericDateErrors),

    /// The claims do not fit the type they are read as: a member it needs is missing or of another
    /// type. Said without the words of serde, which would repeat text from the token.
    DoesNotFit,
}

impl fmt::Display for ClaimsExpectationErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IssMissing => f.write_str("`iss` is expected and missing"),

            Self::IssMismatch => f.write_str("`iss` is not the one expected"),

            Self::IssNotExpected => f.write_str("`iss` came and none is expected"),

            Self::SubMissing => f.write_str("`sub` is expected and missing"),

            Self::SubMismatch => f.write_str("`sub` is not the one expected"),

            Self::AudMissing => f.write_str("`aud` is expected and missing"),

            Self::AudMismatch => f.write_str("`aud` holds none of the names expected"),

            Self::AudNotExpected => f.write_str("`aud` came and no name is expected"),

            Self::Expired => f.write_str("`exp` has passed"),

            Self::NotYetValid => f.write_str("`nbf` has not come"),

            Self::Clock(error) => write!(f, "the clock of the system is {error}"),

            Self::DoesNotFit => f.write_str("the claims do not fit the type they are read as"),
        }
    }
}

impl std::error::Error for ClaimsExpectationErrors {}
