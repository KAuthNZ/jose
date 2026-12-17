use crate::key::Key;

use crate::key::Holds;

use crate::key::Public;

use crate::key::Secret;

use crate::key::Private;

use super::jwk::Jwk;

impl<A> Jwk<Public<A>>
where
    Public<A>: Holds,
{
    /// The key this JWK became when it was bound: what verifies, as the JWK itself does. Its `kid`
    /// stays in the JWK.
    ///
    /// ```
    /// use kauthnz_jose::jwa::Ed25519;
    ///
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// // RFC 8037 A.2.
    /// let jwk = Jwk::read_public(br#"{"kty": "OKP", "crv": "Ed25519",
    ///     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#)?
    ///     .bind::<Ed25519>()?;
    ///
    /// let verifier = jwk.key();
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn key(&self) -> &Key<Public<A>> {
        &self.held
    }
}

impl<A> Jwk<Private<A>>
where
    Private<A>: Holds,
{
    /// The key this JWK became when it was bound: what signs. Its `kid` stays in the JWK, which
    /// signs with it.
    pub fn key(&self) -> &Key<Private<A>> {
        &self.held
    }
}

impl<A> Jwk<Secret<A>>
where
    Secret<A>: Holds,
{
    /// The key this JWK became when it was bound: what signs and verifies, as the JWK itself does.
    /// Its `kid` stays in the JWK, which signs with it.
    pub fn key(&self) -> &Key<Secret<A>> {
        &self.held
    }
}
