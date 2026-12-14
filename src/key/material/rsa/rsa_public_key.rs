use rsa::BoxedUint;

use rsa::PublicKey;

use rsa::traits::PublicKeyParts;

use super::key_rules;

use super::errors::RsaKeyErrors;

#[cfg(feature = "aws-lc-rs")]
use super::rsa_verifying_keys::RsaVerifyingKeys;

/// An RSA public key: `n` from 2048 to 4096 bits, odd and not of RSALib (ROCA), `e` of 65537. With
/// aws-lc, also kept as aws-lc verifies with it.
///
/// `pub` in a module that can't be named from outside the crate: a bound key holds it.
#[derive(Debug, Clone)]
pub struct RsaPublicKey {
    key: PublicKey,

    #[cfg(feature = "aws-lc-rs")]
    aws_lc: RsaVerifyingKeys,
}

impl RsaPublicKey {
    /// The modulus and the public exponent, big endian. These rules first, stricter than the
    /// backend's.
    pub(crate) fn from_components(n: &[u8], e: &[u8]) -> Result<Self, RsaKeyErrors> {
        key_rules::modulus(n)?;

        key_rules::public_exponent(e)?;

        let key = PublicKey::new(
            BoxedUint::from_be_slice_vartime(n),
            BoxedUint::from_be_slice_vartime(e),
        )
        .map_err(|_| RsaKeyErrors::BackendRefused)?;

        Self::from_backend(key)
    }

    pub(super) fn from_backend(key: PublicKey) -> Result<Self, RsaKeyErrors> {
        #[cfg(feature = "aws-lc-rs")]
        let aws_lc = RsaVerifyingKeys::new(&key.n_bytes(), &key.e_bytes())?;

        Ok(Self {
            key,

            #[cfg(feature = "aws-lc-rs")]
            aws_lc,
        })
    }

    /// The key of the backend, for whoever verifies with it: this type only keeps it valid.
    pub(crate) fn public_key(&self) -> &PublicKey {
        &self.key
    }

    /// The key as aws-lc verifies with it, one for each algorithm.
    #[cfg(feature = "aws-lc-rs")]
    pub(crate) fn aws_lc(&self) -> &RsaVerifyingKeys {
        &self.aws_lc
    }

    /// The modulus, big endian, leading zeros trimmed. Variable time, on a public value.
    pub(crate) fn n(&self) -> Box<[u8]> {
        self.key.n_bytes()
    }

    /// The public exponent, the same.
    pub(crate) fn e(&self) -> Box<[u8]> {
        self.key.e_bytes()
    }

    /// The precision every integer of this key is read with: the width of `n`, which is public,
    /// so that it never depends on the length of a secret.
    pub(super) fn precision(&self) -> Result<u32, RsaKeyErrors> {
        self.key
            .n_bytes()
            .len()
            .checked_mul(8)
            .and_then(|bits| u32::try_from(bits).ok())
            .ok_or(RsaKeyErrors::TooLong)
    }
}

/// Equal when their `n` and `e` are: what aws-lc keeps is parsed from them.
impl PartialEq for RsaPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl Eq for RsaPublicKey {}
