use zeroize::Zeroizing;

use crate::jwa::Ed25519;

use super::super::Key;

use super::super::Private;

use super::generates::Generates;

use super::errors::GenerateErrors;

use super::super::material::Ed25519PrivateKey;

impl Generates for Private<Ed25519> {
    /// A seed of 32 random bytes: any is one (RFC 8032 §5.1.5). Filled here and not by the
    /// backend, whose `generate` takes an RNG that may not fail.
    fn generated() -> Result<Key<Self>, GenerateErrors> {
        let mut seed = Zeroizing::new([0u8; 32]);

        getrandom::fill(seed.as_mut()).map_err(|_| GenerateErrors::Rng)?;

        Ok(Key::from_held(Ed25519PrivateKey::from_seed(&seed)?))
    }
}
