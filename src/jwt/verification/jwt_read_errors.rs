use std::fmt;

use crate::jws::CompactErrors;

use crate::jwt::ClaimsReadErrors;

/// Why the token was not read as a JWT, by the layer that refused it: the compact JWS it is
/// (RFC 7519 §3), or its claims set. Nothing here depends on the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtReadErrors {
    Token(CompactErrors),

    Claims(ClaimsReadErrors),
}

impl fmt::Display for JwtReadErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token(error) => error.fmt(f),

            Self::Claims(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for JwtReadErrors {}

impl From<CompactErrors> for JwtReadErrors {
    fn from(error: CompactErrors) -> Self {
        Self::Token(error)
    }
}

impl From<ClaimsReadErrors> for JwtReadErrors {
    fn from(error: ClaimsReadErrors) -> Self {
        Self::Claims(error)
    }
}
