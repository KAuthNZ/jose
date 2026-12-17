use super::super::Key;

use zeroize::Zeroizing;

use crate::jwa::MlDsa44;

use crate::jwa::MlDsa65;

use crate::jwa::MlDsa87;

use ml_dsa::MlDsaParams;

use super::super::Private;

use super::generates::Generates;

use super::errors::GenerateErrors;

use super::super::material::MlDsaPrivateKey;

impl Generates for Private<MlDsa44> {
    fn generated() -> Result<Key<Self>, GenerateErrors> {
        seeded::<ml_dsa::MlDsa44>().map(Key::from_held)
    }
}

impl Generates for Private<MlDsa65> {
    fn generated() -> Result<Key<Self>, GenerateErrors> {
        seeded::<ml_dsa::MlDsa65>().map(Key::from_held)
    }
}

impl Generates for Private<MlDsa87> {
    fn generated() -> Result<Key<Self>, GenerateErrors> {
        seeded::<ml_dsa::MlDsa87>().map(Key::from_held)
    }
}

/// A seed of 32 random bytes: any is one (FIPS 204 Algorithm 1). Filled here and not by the
/// backend, whose generation leaves its copy of the seed behind unwiped.
fn seeded<P>() -> Result<MlDsaPrivateKey<P>, GenerateErrors>
where
    P: MlDsaParams,
{
    let mut seed = Zeroizing::new([0u8; 32]);

    getrandom::fill(seed.as_mut()).map_err(|_| GenerateErrors::Rng)?;

    Ok(MlDsaPrivateKey::from_seed(&seed))
}
