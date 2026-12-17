use std::fmt;

/// Why a signer gave no signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerErrors {
    /// The operating system gave no randomness, which RSA needs to blind its private operation,
    /// PSS for its salt and ML-DSA to hedge its signatures.
    Rng,

    /// The cryptographic library refused to sign. It says no more, on purpose: why it failed
    /// could tell something about the key.
    Backend,
}

impl fmt::Display for SignerErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rng => f.write_str("no randomness to sign with"),

            Self::Backend => f.write_str("the cryptographic backend refused to sign"),
        }
    }
}

impl std::error::Error for SignerErrors {}
