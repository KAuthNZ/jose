use std::fmt;

use crate::jwk::fit::FitErrors;

use crate::jwk::members::KidErrors;

use crate::jwk::members::KeyMetadataErrors;

/// Why a JWK was not built from its key, by the stage that refused what was set on the builder:
/// the same stages, and the same rules, as for a read one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwkBuildErrors {
    Kid(KidErrors),

    Fit(FitErrors),

    Metadata(KeyMetadataErrors),
}

impl From<KidErrors> for JwkBuildErrors {
    fn from(error: KidErrors) -> Self {
        Self::Kid(error)
    }
}

impl From<FitErrors> for JwkBuildErrors {
    fn from(error: FitErrors) -> Self {
        Self::Fit(error)
    }
}

impl From<KeyMetadataErrors> for JwkBuildErrors {
    fn from(error: KeyMetadataErrors) -> Self {
        Self::Metadata(error)
    }
}

impl fmt::Display for JwkBuildErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kid(error) => error.fmt(f),

            Self::Fit(error) => error.fmt(f),

            Self::Metadata(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for JwkBuildErrors {}
