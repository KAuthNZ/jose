use std::fmt;

use crate::jws::SigningErrors;

use crate::jwt::LifetimeErrors;

use crate::jwt::NumericDateErrors;

/// Why no JWT was signed, by what refused it: the JWS it is, the clock of the system, read for its
/// `iat`, or the lifetime given to `expires_in` and the `exp` counted with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtSigningErrors {
    Token(SigningErrors),

    /// The clock of the system, read for the `iat` because none was given, is before the epoch or
    /// The `exp` of `expires_in`, that long after the `iat`, is after 9999.
    Exp(NumericDateErrors),

    /// after 9999.
    Clock(NumericDateErrors),

    /// The span given to `expires_in` is not how long a token can be valid.
    Lifetime(LifetimeErrors),
}

impl fmt::Display for JwtSigningErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token(error) => error.fmt(f),

            Self::Exp(error) => write!(f, "`exp` {error}"),

            Self::Clock(error) => write!(f, "the clock of the system is {error}"),

            Self::Lifetime(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for JwtSigningErrors {}

impl From<SigningErrors> for JwtSigningErrors {
    fn from(error: SigningErrors) -> Self {
        Self::Token(error)
    }
}

impl From<LifetimeErrors> for JwtSigningErrors {
    fn from(error: LifetimeErrors) -> Self {
        Self::Lifetime(error)
    }
}
