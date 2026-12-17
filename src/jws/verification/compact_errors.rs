use std::fmt;

use crate::jwk::KidErrors;

use crate::jwk::JwkErrors;

use crate::header::AlgErrors;

use crate::header::B64Errors;

use crate::header::CtyErrors;

use crate::header::TypErrors;

use crate::header::CritErrors;

use crate::header::HeaderErrors;

use crate::header::HeaderDecodingErrors;

use crate::jws::verification::mode::ModeErrors;

use crate::jws::verification::jose_header::HeaderReadErrors;

/// Why the token was not read as a compact JWS of the mode chosen. Nothing here depends on the
/// key. No variant carries text from the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactErrors {
    HeaderDecoding(HeaderDecodingErrors),

    Header(HeaderErrors),

    Crit(CritErrors),

    Alg(AlgErrors),

    B64(B64Errors),

    Typ(TypErrors),

    Cty(CtyErrors),

    Kid(KidErrors),

    /// The `jwk` of the header, refused as any public JWK would be (RFC 7515 §4.1.3).
    Jwk(JwkErrors),

    Mode(ModeErrors),

    /// Not three segments separated by `.` (RFC 7515 §7.1).
    NotCompact,

    /// Longer than 64 KiB, checked before it is split.
    TokenTooLarge,

    /// Not canonical base64url, or padded. Only with the payload inside: a detached one is never
    /// decoded.
    PayloadNotBase64Url,

    /// Not canonical base64url, or padded: one encoding per signature, so no second token verifies
    /// with it.
    SignatureNotBase64Url,
}

impl fmt::Display for CompactErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::B64(error) => error.fmt(f),

            Self::Alg(error) => error.fmt(f),

            Self::Typ(error) => error.fmt(f),

            Self::Cty(error) => error.fmt(f),

            Self::Kid(error) => error.fmt(f),

            Self::Jwk(error) => error.fmt(f),

            Self::Mode(error) => error.fmt(f),

            Self::Crit(error) => error.fmt(f),

            Self::Header(error) => error.fmt(f),

            Self::HeaderDecoding(error) => error.fmt(f),

            Self::NotCompact => f.write_str("not a compact JWS"),

            Self::TokenTooLarge => f.write_str("token larger than the limit"),

            Self::PayloadNotBase64Url => f.write_str("payload is not canonical base64url"),

            Self::SignatureNotBase64Url => f.write_str("signature is not canonical base64url"),
        }
    }
}

impl std::error::Error for CompactErrors {}

impl From<ModeErrors> for CompactErrors {
    fn from(error: ModeErrors) -> Self {
        Self::Mode(error)
    }
}

/// Flat: an error of the header is one level deep, as any other of the token.
impl From<HeaderReadErrors> for CompactErrors {
    fn from(error: HeaderReadErrors) -> Self {
        match error {
            HeaderReadErrors::B64(error) => Self::B64(error),

            HeaderReadErrors::Alg(error) => Self::Alg(error),

            HeaderReadErrors::Typ(error) => Self::Typ(error),

            HeaderReadErrors::Cty(error) => Self::Cty(error),

            HeaderReadErrors::Kid(error) => Self::Kid(error),

            HeaderReadErrors::Jwk(error) => Self::Jwk(error),

            HeaderReadErrors::Crit(error) => Self::Crit(error),

            HeaderReadErrors::Header(error) => Self::Header(error),

            HeaderReadErrors::Decoding(error) => Self::HeaderDecoding(error),
        }
    }
}
