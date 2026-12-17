use crate::key::Key;

use crate::key::Holds;

use crate::jwk::key::Jwk;

use crate::jwk::key::JwkHolds;

use super::jwk_builder::JwkBuilder;

impl<M> Jwk<M>
where
    M: Holds + JwkHolds<Held = Key<M>>,
{
    /// The JWK of `key`, to be built: its `kty`, `crv`, `alg` and `use` are already its type,
    /// what is left to choose is set on the builder.
    ///
    /// ```
    /// use kauthnz_jose::jwa::Ed25519;
    ///
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::key::Private;
    ///
    /// let builder = Jwk::from_key(Key::<Private<Ed25519>>::generate()?);
    /// # Ok::<(), kauthnz_jose::key::GenerateErrors>(())
    /// ```
    pub fn from_key(key: Key<M>) -> JwkBuilder<M> {
        JwkBuilder {
            key,

            kid: None,
            key_ops: None,
        }
    }
}
