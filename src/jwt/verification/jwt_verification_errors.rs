use std::fmt;

use crate::jws::VerificationErrors;

use crate::jwt::ClaimsExpectationErrors;

/// Why a JWT read was not verified, by the layer that refused it: the JWS it is, or its claims,
/// both judged before the signature. No variant carries text from the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtVerificationErrors {
    Token(VerificationErrors),

    Claims(ClaimsExpectationErrors),
}

impl fmt::Display for JwtVerificationErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token(error) => error.fmt(f),

            Self::Claims(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for JwtVerificationErrors {}

impl From<VerificationErrors> for JwtVerificationErrors {
    fn from(error: VerificationErrors) -> Self {
        Self::Token(error)
    }
}

impl From<ClaimsExpectationErrors> for JwtVerificationErrors {
    fn from(error: ClaimsExpectationErrors) -> Self {
        Self::Claims(error)
    }
}
