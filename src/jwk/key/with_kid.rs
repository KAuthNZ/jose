use crate::jwk::members::Kid;

use crate::jwk::members::KidOf;

use crate::jwk::members::KidErrors;

use super::jwk::Jwk;

use super::jwk_holds::JwkHolds;

impl<M> Jwk<M>
where
    M: JwkHolds,
{
    /// The same key with another `kid`, held to the rules of a read one: as it is given, or
    /// [`Thumbprint::of`](crate::jwk::Thumbprint::of) what it holds, as for
    /// [`set_kid`](crate::jwk::JwkBuilder::set_kid). In the key and not in a token, so that the
    /// JWKS it is published in and the header of a token never differ.
    ///
    /// ```
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// use kauthnz_jose::jwk::Thumbprint;
    ///
    /// // RFC 8037 A.2, read without a kid.
    /// let jwk = Jwk::read_public(br#"{"kty": "OKP", "crv": "Ed25519",
    ///     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#)?
    ///     .with_kid("2026-11-tenant-a")?;
    ///
    /// assert_eq!(jwk.kid(), Some("2026-11-tenant-a"));
    ///
    /// let jwk = jwk.with_kid(Thumbprint::of)?;
    ///
    /// assert_eq!(jwk.kid(), Some("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// A secret has no thumbprint:
    ///
    /// ```compile_fail,E0277
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// use kauthnz_jose::jwk::Thumbprint;
    ///
    /// let secret = Jwk::read_secret(br#"{"kty": "oct",
    ///     "k": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}"#)?
    ///     .with_kid(Thumbprint::of)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn with_kid<K>(self, kid: K) -> Result<Self, KidErrors>
    where
        K: KidOf<M::Held>,
    {
        let kid = Kid::read(kid.kid_of(&self.held))?;

        Ok(Self {
            held: self.held,

            kid: Some(kid),
            key_ops: self.key_ops,
            #[cfg(feature = "x509")]
            certificates: self.certificates,
        })
    }
}
