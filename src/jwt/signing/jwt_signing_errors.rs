use std::fmt;

use crate::jwt::DelayErrors;

use crate::jws::SigningErrors;

use crate::jwt::LifetimeErrors;

use crate::jwt::NumericDateErrors;

/// Why no JWT was signed, by what refused it: the JWS it is, the clock of the system, read for its
/// `iat`, the span given to `expires_in` or `not_before_in` and the date counted with it, or an
/// `nbf` and an `exp` that leave no instant it is valid at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtSigningErrors {
    Token(SigningErrors),

    /// The `exp` of `expires_in`, that long after the `nbf` or else the `iat`, is after 9999.
    Exp(NumericDateErrors),

    /// The clock of the system, read for the `iat` because none was given, is before the epoch or
    /// after 9999.
    Clock(NumericDateErrors),

    /// The span given to `expires_in` is not how long a token can be valid.
    Lifetime(LifetimeErrors),

    /// The `nbf` of `not_before_in`, that long after the `iat`, is after 9999.
    Nbf(NumericDateErrors),

    /// The span given to `not_before_in` is not how long after its `iat` a token can start to be
    /// valid.
    Delay(DelayErrors),

    /// Its `nbf` is not before its `exp`: valid from the one on and only before the other
    /// (RFC 7519 §4.1.4, §4.1.5), it never would be.
    NeverValid,
}

impl fmt::Display for JwtSigningErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token(error) => error.fmt(f),

            Self::Exp(error) => write!(f, "`exp` {error}"),

            Self::Clock(error) => write!(f, "the clock of the system is {error}"),

            Self::Lifetime(error) => error.fmt(f),

            Self::Nbf(error) => write!(f, "`nbf` {error}"),

            Self::Delay(error) => error.fmt(f),

            Self::NeverValid => {
                f.write_str("`nbf` is not before `exp`, so it would never be valid")
            }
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

impl From<DelayErrors> for JwtSigningErrors {
    fn from(error: DelayErrors) -> Self {
        Self::Delay(error)
    }
}
