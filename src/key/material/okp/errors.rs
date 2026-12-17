use std::fmt;

/// Why Ed25519 material was refused: what the key is, whatever it was written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ed25519Errors {
    /// A public key that is not the encoding of a point of the curve.
    NotOnCurve,

    /// A public key that is not the one encoding of its point (RFC 8032 §5.1.3).
    NonCanonical,

    /// A public key of small order: a signature of it verifies for almost any message.
    SmallOrder,

    /// A public key of mixed order: no real signer has it, and verifiers disagree on its
    /// signatures.
    MixedOrder,

    /// A private key whose public key is not the one it came with.
    KeyMismatch,
}

impl fmt::Display for Ed25519Errors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotOnCurve => "the public key is not a point of the curve",

            Self::NonCanonical => "the public key is not the canonical encoding of its point",

            Self::SmallOrder => "the public key is a point of small order",

            Self::MixedOrder => "the public key is a point of mixed order",

            Self::KeyMismatch => "the private key is not the one of the public key",
        })
    }
}

impl std::error::Error for Ed25519Errors {}
