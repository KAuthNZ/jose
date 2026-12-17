use std::fmt;

use crate::jwt::AudErrors;

use crate::jwt::IssErrors;

use crate::jwt::JtiErrors;

use crate::jwt::SubErrors;

use crate::jwt::NumericDateErrors;

/// The claims set as it came: is it a JWT Claims Set (RFC 7519 §4)? The variant says which claim,
/// the error inside says why. No variant carries text from the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimsReadErrors {
    /// Not JSON, or not UTF-8 (RFC 7519 §7.2).
    NotJson,

    NotAnObject,

    /// A member name more than once, in the claims set (RFC 7519 §4) or in any object nested in
    /// an extra claim.
    DuplicateClaims,

    Iss(IssErrors),

    Sub(SubErrors),

    Aud(AudErrors),

    Jti(JtiErrors),

    Exp(NumericDateErrors),

    Nbf(NumericDateErrors),

    Iat(NumericDateErrors),
}

impl fmt::Display for ClaimsReadErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotJson => f.write_str("claims set is not JSON"),

            Self::NotAnObject => f.write_str("claims set is not a JSON object"),

            Self::DuplicateClaims => f.write_str("claims set repeats a member name"),

            Self::Iss(error) => error.fmt(f),

            Self::Sub(error) => error.fmt(f),

            Self::Aud(error) => error.fmt(f),

            Self::Jti(error) => error.fmt(f),

            Self::Exp(error) => write!(f, "`exp` {error}"),

            Self::Nbf(error) => write!(f, "`nbf` {error}"),

            Self::Iat(error) => write!(f, "`iat` {error}"),
        }
    }
}

impl std::error::Error for ClaimsReadErrors {}
