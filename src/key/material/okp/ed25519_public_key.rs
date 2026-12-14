use ed25519_dalek::VerifyingKey;

use super::errors::Ed25519Errors;

#[cfg(feature = "aws-lc-rs")]
use aws_lc_rs::signature::ED25519;

#[cfg(feature = "aws-lc-rs")]
use aws_lc_rs::signature::ParsedPublicKey;

/// An Ed25519 public key, one a real signer could have: what a key bound to Ed25519 verifies with.
/// With aws-lc, also kept as aws-lc verifies with it, parsed once.
///
/// `pub` in a module that can't be named from outside the crate: a bound key holds it.
#[derive(Debug, Clone)]
pub struct Ed25519PublicKey {
    key: VerifyingKey,

    #[cfg(feature = "aws-lc-rs")]
    aws_lc: ParsedPublicKey,
}

impl Ed25519PublicKey {
    /// The 32 bytes of an encoded point (RFC 8032 §5.1.5), refused unless a real signer could
    /// have it.
    pub(crate) fn from_bytes(bytes: &[u8; 32]) -> Result<Self, Ed25519Errors> {
        let key = VerifyingKey::from_bytes(bytes).map_err(|_| Ed25519Errors::NotOnCurve)?;

        // First, since every non-canonical encoding is of a point of small or mixed order: the
        // backend reduces a `y` of p or above.
        if key.to_edwards().compress().to_bytes() != *bytes {
            return Err(Ed25519Errors::NonCanonical);
        }

        if key.is_weak() {
            return Err(Ed25519Errors::SmallOrder);
        }

        if !key.to_edwards().is_torsion_free() {
            return Err(Ed25519Errors::MixedOrder);
        }

        Self::from_backend(key)
    }

    /// One the private key already holds, checked when it was made.
    pub(super) fn from_backend(key: VerifyingKey) -> Result<Self, Ed25519Errors> {
        #[cfg(feature = "aws-lc-rs")]
        let aws_lc = ParsedPublicKey::new(&ED25519, key.as_bytes())
            .map_err(|_| Ed25519Errors::NotOnCurve)?;

        Ok(Self {
            key,

            #[cfg(feature = "aws-lc-rs")]
            aws_lc,
        })
    }

    /// The 32 bytes of the encoded point (RFC 8032 §5.1.5).
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        self.key.as_bytes()
    }

    /// The key of the backend, for whoever verifies with it: this type only keeps it valid.
    #[cfg(feature = "rust_crypto")]
    pub(crate) fn verifying_key(&self) -> &VerifyingKey {
        &self.key
    }

    /// The key as aws-lc verifies with it, for whoever verifies with it.
    #[cfg(feature = "aws-lc-rs")]
    pub(crate) fn aws_lc(&self) -> &ParsedPublicKey {
        &self.aws_lc
    }
}

/// Equal when their points are: what aws-lc keeps is parsed from the point.
impl PartialEq for Ed25519PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl Eq for Ed25519PublicKey {}
