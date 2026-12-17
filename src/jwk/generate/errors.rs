use std::fmt;

use crate::jwk::builder::JwkBuildErrors;

/// Why a key was not generated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerateErrors {
    /// The operating system gave no randomness.
    Rng,

    /// The JWK was not built from the generated key.
    Build(JwkBuildErrors),

    /// The algorithm takes a key of another mode: a symmetric one for a private key, or an
    /// asymmetric one for a secret.
    NotForThisMode,

    /// The algorithm is in the registry, but this library does not implement it yet.
    Unsupported,

    /// An RSA algorithm, whose size it does not name: generated with its size.
    RsaSizeRequired,

    /// Not an RSA algorithm, generated with a size only RSA takes.
    NotRsa,

    /// The key itself was not generated.
    Key(crate::key::GenerateErrors),
}

impl From<JwkBuildErrors> for GenerateErrors {
    fn from(error: JwkBuildErrors) -> Self {
        Self::Build(error)
    }
}

impl From<crate::key::GenerateErrors> for GenerateErrors {
    fn from(error: crate::key::GenerateErrors) -> Self {
        Self::Key(error)
    }
}

impl fmt::Display for GenerateErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rng => f.write_str("the operating system gave no randomness"),

            Self::Build(error) => error.fmt(f),

            Self::NotForThisMode => f.write_str("the algorithm takes a key of another mode"),

            Self::Unsupported => f.write_str("the algorithm is not supported"),

            Self::RsaSizeRequired => f.write_str("an RSA key is generated with its size"),

            Self::NotRsa => f.write_str("only an RSA key is generated with a size"),

            Self::Key(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for GenerateErrors {}
