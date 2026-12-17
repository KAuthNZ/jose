use std::fmt;

use crate::jwk::KidErrors;

use crate::header::HeaderErrors;

use crate::header::ExtraParamErrors;

use super::signer_errors::SignerErrors;

/// Why no JWS was signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningErrors {
    Header(HeaderErrors),

    ExtraParam(ExtraParamErrors),

    /// The `kid` of the header is one this crate would not read back.
    Kid(KidErrors),

    /// Compact only: `header..signature` is the form of a detached payload (RFC 7515 Appendix F).
    EmptyPayload,

    /// The signer gave a signature of a length its alg can not have: [`Signer`] is open, so whoever
    /// implements it may return anything.
    ///
    /// [`Signer`]: super::Signer
    SignatureLength,

    Signer(SignerErrors),
}

impl fmt::Display for SigningErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kid(error) => error.fmt(f),

            Self::Header(error) => error.fmt(f),

            Self::Signer(error) => error.fmt(f),

            Self::ExtraParam(error) => error.fmt(f),

            Self::EmptyPayload => f.write_str("a compact JWS can not have an empty payload"),

            Self::SignatureLength => {
                f.write_str("the signer gave a signature of a length its alg can not have")
            }
        }
    }
}

impl std::error::Error for SigningErrors {}

impl From<HeaderErrors> for SigningErrors {
    fn from(error: HeaderErrors) -> Self {
        Self::Header(error)
    }
}

impl From<ExtraParamErrors> for SigningErrors {
    fn from(error: ExtraParamErrors) -> Self {
        Self::ExtraParam(error)
    }
}

impl From<KidErrors> for SigningErrors {
    fn from(error: KidErrors) -> Self {
        Self::Kid(error)
    }
}

impl From<SignerErrors> for SigningErrors {
    fn from(error: SignerErrors) -> Self {
        Self::Signer(error)
    }
}
