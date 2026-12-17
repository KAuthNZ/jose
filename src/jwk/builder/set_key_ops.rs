use crate::key::Holds;

use crate::jwk::members::KeyOp;

use super::jwk_builder::JwkBuilder;

impl<M> JwkBuilder<M>
where
    M: Holds,
{
    /// The `key_ops` of the JWK, judged when it is built: only what the key does in its mode
    /// under its algorithm. Set again, the last one is kept.
    ///
    /// ```
    /// use kauthnz_jose::jwa::Hs256;
    ///
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// use kauthnz_jose::jwk::KeyOp;
    ///
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::key::Secret;
    ///
    /// let builder = Jwk::from_key(Key::<Secret<Hs256>>::generate()?).set_key_ops(&[KeyOp::Verify]);
    /// # Ok::<(), kauthnz_jose::key::GenerateErrors>(())
    /// ```
    pub fn set_key_ops(mut self, key_ops: &[KeyOp]) -> Self {
        self.key_ops = Some(key_ops.to_vec());

        self
    }
}
