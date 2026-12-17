use std::fmt;

use sha2::Digest;

use sha2::Sha256;

use crate::base64url;

use crate::jwk::key_types::Publishes;

/// The SHA-256 JWK Thumbprint of a key (RFC 7638): the hash of its required public members, in
/// lexicographic order, without whitespace. Written as base64url, as a `kid` built from it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thumbprint([u8; 32]);

impl Thumbprint {
    /// The thumbprint of `key`: of what it publishes, nothing else. A private key has the one of
    /// its public key; a secret has none, it would be the hash of the secret itself. Passed as
    /// it is to [`JwkBuilder::set_kid`](crate::jwk::JwkBuilder::set_kid), it is the `kid` of the
    /// key being built.
    ///
    /// ```
    /// use kauthnz_jose::jwa::Es256;
    ///
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::key::Private;
    ///
    /// use kauthnz_jose::jwk::Thumbprint;
    ///
    /// let key = Key::<Private<Es256>>::generate()?;
    ///
    /// assert_eq!(Thumbprint::of(&key), Thumbprint::of(&key.public()));
    /// # Ok::<(), kauthnz_jose::key::GenerateErrors>(())
    /// ```
    ///
    /// ```compile_fail,E0277
    /// use kauthnz_jose::jwa::Hs256;
    ///
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::key::Secret;
    ///
    /// use kauthnz_jose::jwk::Thumbprint;
    ///
    /// let thumbprint = Thumbprint::of(&Key::<Secret<Hs256>>::generate()?);
    /// # Ok::<(), kauthnz_jose::key::GenerateErrors>(())
    /// ```
    pub fn of<K>(key: &K) -> Self
    where
        K: Publishes,
    {
        Self(Sha256::digest(key.public_members().thumbprint_json().as_bytes()).into())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Thumbprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&base64url::encode(&self.0))
    }
}
