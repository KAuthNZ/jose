use zeroize::Zeroizing;

use super::errors::OctKeyErrors;

use super::super::duplicate::Duplicate;

#[cfg(feature = "aws-lc-rs")]
use super::aws_lc_hmac_keys::HmacKeys;

/// A symmetric secret: any bytes but none are a key; whether they are enough for an algorithm is
/// judged with the algorithm. With aws-lc, also kept keyed into HMAC once for each hash.
///
/// Without `Debug` on purpose: the secret is never printed. Not `Clone` either: copied only by
/// `Duplicate`, each copy wiped on drop.
pub struct OctSecretKey {
    k: Zeroizing<Vec<u8>>,

    #[cfg(feature = "aws-lc-rs")]
    keyed: HmacKeys,
}

impl OctSecretKey {
    /// The bytes of the secret, kept in the buffer they came in, wiped on drop.
    pub(crate) fn from_bytes(k: Zeroizing<Vec<u8>>) -> Result<Self, OctKeyErrors> {
        if k.is_empty() {
            return Err(OctKeyErrors::Empty);
        }

        Ok(Self::new(k))
    }

    /// A secret of random bytes, generated for an algorithm that takes its size.
    pub(crate) fn generated(k: Zeroizing<Vec<u8>>) -> Self {
        Self::new(k)
    }

    fn new(k: Zeroizing<Vec<u8>>) -> Self {
        Self {
            #[cfg(feature = "aws-lc-rs")]
            keyed: HmacKeys::new(&k),

            k,
        }
    }

    /// For the MAC it keys; the bytes stay in this buffer, wiped on drop.
    pub(crate) fn secret(&self) -> &[u8] {
        &self.k
    }

    /// The secret keyed into HMAC by aws-lc, for whoever makes a MAC with it.
    #[cfg(feature = "aws-lc-rs")]
    pub(crate) fn keyed(&self) -> &HmacKeys {
        &self.keyed
    }

    /// In bytes.
    pub(crate) fn len(&self) -> usize {
        self.k.len()
    }
}

impl Duplicate for OctSecretKey {
    fn duplicate(&self) -> Self {
        Self {
            k: self.k.clone(),

            #[cfg(feature = "aws-lc-rs")]
            keyed: self.keyed.clone(),
        }
    }
}
