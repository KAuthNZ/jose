use std::fmt;

use crate::jws::SigningErrors;

use crate::jwt::NumericDateErrors;

/// Why no JWT was signed, by what refused it: the JWS it is, or the clock of the system, read for
/// its `iat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtSigningErrors {
    Token(SigningErrors),

    /// The clock of the system, read for the `iat` because none was given, is before the epoch or
    /// after 9999.
    Clock(NumericDateErrors),
}

impl fmt::Display for JwtSigningErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token(error) => error.fmt(f),

            Self::Clock(error) => write!(f, "the clock of the system is {error}"),
        }
    }
}

impl std::error::Error for JwtSigningErrors {}

impl From<SigningErrors> for JwtSigningErrors {
    fn from(error: SigningErrors) -> Self {
        Self::Token(error)
    }
}
