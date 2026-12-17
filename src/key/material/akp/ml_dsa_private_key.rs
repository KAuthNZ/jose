use ml_dsa::Seed;

use ml_dsa::SigningKey;

use ml_dsa::MlDsaParams;

use ml_dsa::VerifyingKey;

use super::errors::MlDsaErrors;

use ml_dsa::ExpandedSigningKey;

use ml_dsa::EncodedVerifyingKey;

use super::super::duplicate::Duplicate;

use super::super::public_side::PublicSide;

use super::ml_dsa_public_key::MlDsaPublicKey;

/// An ML-DSA private key of the parameter set `P`: its seed (RFC 9964 §4), the key expanded from
/// it and its public key, all three from the seed. What a key bound to the algorithm of `P` signs
/// with.
///
/// `pub` for the same reason as [`MlDsaPublicKey`]. Without `Debug` on purpose: the seed is never
/// printed. Not `Clone` either: copied only by `Duplicate`, each copy wiped on drop.
pub struct MlDsaPrivateKey<P>(SigningKey<P>)
where
    P: MlDsaParams;

impl<P> MlDsaPrivateKey<P>
where
    P: MlDsaParams,
{
    /// A seed with the public key it came with, refused unless that public key is the one of the
    /// seed (RFC 9964 §7.4).
    pub(crate) fn from_bytes(
        public: &EncodedVerifyingKey<P>,
        seed: &[u8; 32],
    ) -> Result<Self, MlDsaErrors> {
        let key = Self::from_seed(seed);

        if key.public_key().encode() != *public {
            return Err(MlDsaErrors::KeyMismatch);
        }

        Ok(key)
    }

    /// A key from its seed, expanded by `KeyGen_internal` (FIPS 204 Algorithm 6): any 32 bytes
    /// are one.
    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_seed(<&Seed>::from(seed)))
    }

    /// `priv` as RFC 9964 §4 writes it: the seed, 32 bytes.
    pub(crate) fn seed(&self) -> &[u8; 32] {
        self.0.as_seed().into()
    }

    /// The expanded key, for whoever signs with it: the backend signs hedged only through it, and
    /// reaches it only by a door it leaves out of its docs.
    pub(crate) fn expanded_key(&self) -> &ExpandedSigningKey<P> {
        self.0.expanded_key()
    }

    /// The one the backend derives with the expanded key and keeps.
    fn public_key(&self) -> &VerifyingKey<P> {
        self.0.as_ref()
    }
}

impl<P> Duplicate for MlDsaPrivateKey<P>
where
    P: MlDsaParams,
{
    fn duplicate(&self) -> Self {
        Self(self.0.clone())
    }
}

/// The same key without its seed.
impl<P> PublicSide for MlDsaPrivateKey<P>
where
    P: MlDsaParams,
{
    type Public = MlDsaPublicKey<P>;

    fn public(&self) -> MlDsaPublicKey<P> {
        MlDsaPublicKey::from_backend(self.public_key().clone())
    }
}
