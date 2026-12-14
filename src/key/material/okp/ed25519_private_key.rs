use ed25519_dalek::SigningKey;

use super::errors::Ed25519Errors;

use super::super::duplicate::Duplicate;

use super::super::public_side::PublicSide;

use super::ed25519_public_key::Ed25519PublicKey;

#[cfg(feature = "aws-lc-rs")]
use aws_lc_rs::signature::Ed25519KeyPair;

/// An Ed25519 private key with its public key, `public` checked to be the one of `d`: what a key
/// bound to Ed25519 signs with. With aws-lc, also kept as aws-lc signs with it, handed to it once.
///
/// `pub` for the same reason as [`Ed25519PublicKey`]. Without `Debug` on purpose: `d` is never
/// printed. Not `Clone` either: copied only by `Duplicate`, each copy wiped on drop.
pub struct Ed25519PrivateKey {
    d: SigningKey,

    public: Ed25519PublicKey,

    #[cfg(feature = "aws-lc-rs")]
    aws_lc: Ed25519KeyPair,
}

impl Ed25519PrivateKey {
    /// A seed with the public key it came with, refused unless that public key is one a real
    /// signer could have and the one of the seed.
    pub(crate) fn from_bytes(public: &[u8; 32], seed: &[u8; 32]) -> Result<Self, Ed25519Errors> {
        let public = Ed25519PublicKey::from_bytes(public)?;

        let key = Self::from_seed(seed)?;

        if key.public.as_bytes() != public.as_bytes() {
            return Err(Ed25519Errors::KeyMismatch);
        }

        Ok(key)
    }

    /// A key from a seed: any 32 bytes are one (RFC 8032 §5.1.5).
    pub(crate) fn from_seed(seed: &[u8; 32]) -> Result<Self, Ed25519Errors> {
        let d = SigningKey::from_bytes(seed);

        let public = Ed25519PublicKey::from_backend(d.verifying_key())?;

        #[cfg(feature = "aws-lc-rs")]
        let aws_lc = Ed25519KeyPair::from_seed_and_public_key(seed, public.as_bytes())
            .map_err(|_| Ed25519Errors::KeyMismatch)?;

        Ok(Self {
            d,
            public,

            #[cfg(feature = "aws-lc-rs")]
            aws_lc,
        })
    }

    /// `d` as RFC 8037 §2 writes it: the seed, the 32 bytes of the private key (RFC 8032 §5.1.5).
    pub(crate) fn d(&self) -> &[u8; 32] {
        self.d.as_bytes()
    }

    /// The key of the backend, for whoever signs with it: this type only keeps it valid.
    #[cfg(feature = "rust_crypto")]
    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.d
    }

    /// The key as aws-lc signs with it, for whoever signs with it.
    #[cfg(feature = "aws-lc-rs")]
    pub(crate) fn aws_lc(&self) -> &Ed25519KeyPair {
        &self.aws_lc
    }
}

impl Duplicate for Ed25519PrivateKey {
    fn duplicate(&self) -> Self {
        Self {
            d: self.d.clone(),
            public: self.public.clone(),

            #[cfg(feature = "aws-lc-rs")]
            aws_lc: self.aws_lc.clone(),
        }
    }
}

/// The same key without `d`.
impl PublicSide for Ed25519PrivateKey {
    type Public = Ed25519PublicKey;

    fn public(&self) -> Ed25519PublicKey {
        self.public.clone()
    }
}
