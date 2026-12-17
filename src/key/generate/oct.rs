use zeroize::Zeroizing;

use crate::jwa::Hs256;

use crate::jwa::Hs384;

use crate::jwa::Hs512;

use super::super::Key;

use super::super::Secret;

use super::generates::Generates;

use super::errors::GenerateErrors;

use super::super::material::OctSecretKey;

/// 32 bytes: the output of its hash, the least RFC 7518 §3.2 lets it take.
impl Generates for Secret<Hs256> {
    fn generated() -> Result<Key<Self>, GenerateErrors> {
        Ok(Key::from_secret(random_secret(32)?)?)
    }
}

/// 48 bytes, as for HS256.
impl Generates for Secret<Hs384> {
    fn generated() -> Result<Key<Self>, GenerateErrors> {
        Ok(Key::from_secret(random_secret(48)?)?)
    }
}

/// 64 bytes, as for HS256.
impl Generates for Secret<Hs512> {
    fn generated() -> Result<Key<Self>, GenerateErrors> {
        Ok(Key::from_secret(random_secret(64)?)?)
    }
}

fn random_secret(len: usize) -> Result<OctSecretKey, GenerateErrors> {
    let mut k = Zeroizing::new(vec![0u8; len]);

    getrandom::fill(&mut k).map_err(|_| GenerateErrors::Rng)?;

    Ok(OctSecretKey::generated(k))
}
