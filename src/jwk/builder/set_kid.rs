use crate::key::Key;

use crate::key::Holds;

use crate::jwk::members::KidOf;

use super::jwk_builder::JwkBuilder;

impl<M> JwkBuilder<M>
where
    M: Holds,
{
    /// The `kid` of the JWK, judged when it is built by the rules of a read one: as it is given,
    /// or [`Thumbprint::of`](crate::jwk::Thumbprint::of) the key being built. Set again, the last
    /// one is kept.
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
    /// use kauthnz_jose::jwk::Thumbprint;
    ///
    /// let builder = Jwk::from_key(Key::<Private<Ed25519>>::generate()?).set_kid("2026-11");
    ///
    /// let builder = Jwk::from_key(Key::<Private<Ed25519>>::generate()?).set_kid(Thumbprint::of);
    /// # Ok::<(), kauthnz_jose::key::GenerateErrors>(())
    /// ```
    ///
    /// A secret has no thumbprint:
    ///
    /// ```compile_fail,E0277
    /// use kauthnz_jose::jwa::Hs256;
    ///
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::key::Secret;
    ///
    /// use kauthnz_jose::jwk::Thumbprint;
    ///
    /// let builder = Jwk::from_key(Key::<Secret<Hs256>>::generate()?).set_kid(Thumbprint::of);
    /// # Ok::<(), kauthnz_jose::key::GenerateErrors>(())
    /// ```
    pub fn set_kid<K>(mut self, kid: K) -> Self
    where
        K: KidOf<Key<M>>,
    {
        self.kid = Some(kid.kid_of(&self.key));

        self
    }
}
