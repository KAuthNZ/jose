use crate::key::Key;

use crate::jwk::key::Jwk;

use crate::key::Holds;

use crate::jwk::mode::HoldsAlg;

use crate::key::Private;

use crate::jwk::thumbprint::Thumbprint;

use crate::key::material::RsaPrivateKey;

use super::errors::GenerateErrors;

use crate::key::RsaModulus;

use crate::jwk::fit::ModeOperations;

impl<A> Jwk<Private<A>>
where
    Private<A>: Holds<Held = RsaPrivateKey> + HoldsAlg + ModeOperations,
{
    /// A new RSA key of `modulus` bits, `e` 65537, its `kid` its thumbprint. The size is chosen,
    /// so not through `generate`, which takes nothing.
    ///
    /// ```no_run
    /// use kauthnz_jose::jwa::Rs256;
    ///
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// use kauthnz_jose::key::Private;
    ///
    /// use kauthnz_jose::key::RsaModulus;
    ///
    /// let signer = Jwk::<Private<Rs256>>::generate_rsa(RsaModulus::Bits3072)?;
    /// # Ok::<(), kauthnz_jose::jwk::GenerateErrors>(())
    /// ```
    pub fn generate_rsa(modulus: RsaModulus) -> Result<Self, GenerateErrors> {
        Ok(Jwk::from_key(Key::generate_rsa(modulus)?)
            .set_kid(Thumbprint::of)
            .build()?)
    }
}
