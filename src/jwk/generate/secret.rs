use crate::key::Key;

use crate::base64url;

use crate::key::Secret;

use crate::jwk::key::Jwk;

use crate::key::Generates;

use crate::jwk::mode::HoldsAlg;

use super::errors::GenerateErrors;

use crate::jwk::fit::ModeOperations;

use super::constants::RANDOM_KID_LEN;

impl<A> Jwk<Secret<A>>
where
    Secret<A>: Generates + HoldsAlg + ModeOperations,
{
    /// A new [`Key`] for `A`, its `kid` random: its thumbprint would be the hash of the secret.
    /// Only to find the key; it says nothing of it.
    ///
    /// ```
    /// use kauthnz_jose::jwa::Hs256;
    ///
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// use kauthnz_jose::key::Secret;
    ///
    /// let secret = Jwk::<Secret<Hs256>>::generate()?;
    /// # Ok::<(), kauthnz_jose::jwk::GenerateErrors>(())
    /// ```
    pub fn generate() -> Result<Self, GenerateErrors> {
        Ok(Jwk::from_key(Key::generate()?)
            .set_kid(random_kid()?)
            .build()?)
    }
}

fn random_kid() -> Result<String, GenerateErrors> {
    let mut bytes = [0u8; RANDOM_KID_LEN];

    getrandom::fill(&mut bytes).map_err(|_| GenerateErrors::Rng)?;

    Ok(base64url::encode(&bytes))
}
