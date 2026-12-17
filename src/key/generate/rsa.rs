use rsa::PrivateKey;

use getrandom::SysRng;

use super::super::Key;

use super::super::Holds;

use super::super::Private;

use super::errors::GenerateErrors;

use super::rsa_modulus::RsaModulus;

use super::super::material::RsaPrivateKey;

impl<A> Key<Private<A>>
where
    Private<A>: Holds<Held = RsaPrivateKey>,
{
    /// A new RSA key of `modulus` bits, `e` 65537. The size is chosen, so not through
    /// [`generate`](Key::generate), which takes nothing.
    ///
    /// ```no_run
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jwa::Rs256;
    ///
    /// use kauthnz_jose::key::Private;
    ///
    /// use kauthnz_jose::key::RsaModulus;
    ///
    /// let signer = Key::<Private<Rs256>>::generate_rsa(RsaModulus::Bits3072)?;
    /// # Ok::<(), kauthnz_jose::key::GenerateErrors>(())
    /// ```
    pub fn generate_rsa(modulus: RsaModulus) -> Result<Self, GenerateErrors> {
        let key =
            PrivateKey::new(&mut SysRng, modulus.bits()).map_err(|_| GenerateErrors::RsaBackend)?;

        Ok(Key::from_held(RsaPrivateKey::generated(key)?))
    }
}
