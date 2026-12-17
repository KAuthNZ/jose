use std::fmt;

use super::super::material::OctKeyErrors;

/// Why a key was not made for an algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyErrors {
    /// A secret shorter than the output of the hash of its algorithm (RFC 7518 §3.2).
    SecretTooShort,

    /// The secret was refused before its algorithm was asked.
    OctKey(OctKeyErrors),
}

impl fmt::Display for KeyErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecretTooShort => f.write_str("the secret is shorter than its algorithm takes"),

            Self::OctKey(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for KeyErrors {}

impl From<OctKeyErrors> for KeyErrors {
    fn from(error: OctKeyErrors) -> Self {
        Self::OctKey(error)
    }
}
