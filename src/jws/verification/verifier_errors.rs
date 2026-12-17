use std::fmt;

/// A single case on purpose: the error says nothing about why the signature was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifierErrors {
    InvalidSignature,
}

impl fmt::Display for VerifierErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSignature => f.write_str("invalid signature"),
        }
    }
}

impl std::error::Error for VerifierErrors {}
