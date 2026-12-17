use std::fmt;

/// Why ML-DSA material was refused: what the key is, whatever it was written in. Any bytes of
/// its length are a public key (FIPS 204 Algorithm 23) and any 32 bytes a seed (Algorithm 6):
/// only the pair can be wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaErrors {
    /// A seed whose public key is not the one it came with (RFC 9964 §7.4).
    KeyMismatch,
}

impl fmt::Display for MlDsaErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::KeyMismatch => "the private key is not the one of the public key",
        })
    }
}

impl std::error::Error for MlDsaErrors {}
