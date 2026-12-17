use super::decoding;

use zeroize::Zeroizing;

use crate::key::material::Duplicate;

use super::akp_public_key::AkpPublicKey;

use super::super::classification::ClassificationErrors;

/// The private key of an AKP JWK (RFC 9964 §3), `pub` and `priv` decoded and nothing more, as
/// [`AkpPublicKey`]. Whether `priv` is the one of `pub` (§7.4) can only be known for an
/// algorithm: the bind checks it, before anything is signed.
///
/// Without `Debug` on purpose: `priv` is never printed. Not `Clone` either: copied only by
/// `Duplicate`, each copy wiped on drop.
pub struct AkpPrivateKey {
    public: AkpPublicKey,

    private: Zeroizing<Vec<u8>>,
}

impl AkpPrivateKey {
    /// `pub` and `priv` as they came in the JWK.
    pub(in crate::jwk) fn read(public: &str, private: &str) -> Result<Self, ClassificationErrors> {
        Ok(Self {
            public: AkpPublicKey::read(public)?,
            private: decoding::private(private)?,
        })
    }

    /// The same key without `priv`.
    pub(crate) fn public(&self) -> AkpPublicKey {
        self.public.clone()
    }

    /// In bytes, of its `pub`, as [`AkpPublicKey::public_len`].
    pub(crate) fn public_len(&self) -> usize {
        self.public.public_len()
    }

    /// `pub` and `priv` as they came, for the bind to read for its algorithm.
    pub(crate) fn as_bytes(&self) -> (&[u8], &[u8]) {
        (self.public.as_bytes(), &self.private)
    }
}

impl Duplicate for AkpPrivateKey {
    fn duplicate(&self) -> Self {
        Self {
            public: self.public.clone(),
            private: self.private.clone(),
        }
    }
}
