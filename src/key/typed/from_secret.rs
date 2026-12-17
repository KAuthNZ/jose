use zeroize::Zeroizing;

use super::key::Key;

use super::holds::Holds;

use super::errors::KeyErrors;

use super::super::mode::Secret;

use crate::jwa::TypedSigningAlgorithm;

use super::super::material::OctSecretKey;

impl<A> Key<Secret<A>>
where
    A: TypedSigningAlgorithm,
    Secret<A>: Holds<Held = OctSecretKey>,
{
    /// The key for `A` of these bytes, copied into a buffer wiped on drop. Those given stay the
    /// caller's to wipe.
    ///
    /// ```
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jwa::Hs256;
    ///
    /// use kauthnz_jose::key::Secret;
    ///
    /// let key = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32])?;
    /// # Ok::<(), kauthnz_jose::key::KeyErrors>(())
    /// ```
    ///
    /// At least as long as the output of the hash of `A` (RFC 7518 §3.2).
    ///
    /// ```
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jwa::Hs384;
    ///
    /// use kauthnz_jose::key::Secret;
    ///
    /// use kauthnz_jose::key::KeyErrors;
    ///
    /// let short = Key::<Secret<Hs384>>::from_bytes(&[0x2a; 32]);
    ///
    /// assert_eq!(short.err(), Some(KeyErrors::SecretTooShort));
    /// ```
    ///
    /// Only for a symmetric algorithm: a secret has no curve.
    ///
    /// ```compile_fail,E0277
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jwa::Es256;
    ///
    /// use kauthnz_jose::key::Secret;
    ///
    /// let key = Key::<Secret<Es256>>::from_bytes(&[0x2a; 32]);
    /// ```
    pub fn from_bytes(secret: &[u8]) -> Result<Self, KeyErrors> {
        let held = OctSecretKey::from_bytes(Zeroizing::new(secret.to_vec()))?;

        Self::from_secret(held)
    }

    /// The one door a secret goes through to be a key for `A`: at least as long as the output
    /// of its hash (RFC 7518 §3.2). Judged here whoever judged it before, so no `Key<Secret<A>>`
    /// holds less.
    pub(crate) fn from_secret(secret: OctSecretKey) -> Result<Self, KeyErrors> {
        let fits = A::ALG
            .min_secret_len()
            .is_some_and(|min| secret.len() >= min);

        if !fits {
            return Err(KeyErrors::SecretTooShort);
        }

        Ok(Key { held: secret })
    }
}
