use std::fmt;

use super::verifier_errors::VerifierErrors;

/// Why a JWS read in shape was not verified by the key. What `typ`, `cty` and `extensions`
/// require is checked before, in their own step. No variant carries text from the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationErrors {
    /// The `alg` of the token is not the one of your key: the token never picks how it is
    /// checked (RFC 8725 §3.1).
    AlgMismatch,

    /// `crit` lists an extension nobody understood: without `extensions`, only `b64` is
    /// (RFC 7515 §4.1.11).
    CritNotUnderstood,

    Verifier(VerifierErrors),
}

impl fmt::Display for VerificationErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verifier(error) => error.fmt(f),

            Self::AlgMismatch => f.write_str("`alg` is not the one of the key"),

            Self::CritNotUnderstood => {
                f.write_str("`crit` lists an extension that is not understood")
            }
        }
    }
}

impl std::error::Error for VerificationErrors {}

impl From<VerifierErrors> for VerificationErrors {
    fn from(error: VerifierErrors) -> Self {
        Self::Verifier(error)
    }
}
