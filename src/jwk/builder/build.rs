use crate::key::Key;

use crate::key::Holds;

use crate::jwk::key::Jwk;

use crate::jwa::Algorithm;

use crate::jwk::members::Kid;

use crate::jwk::key::JwkHolds;

use crate::jwk::fit::FitErrors;

use crate::jwk::mode::HoldsAlg;

use crate::jwk::members::KeyAlg;

use crate::jwk::fit::ModeOperations;

use crate::jwk::members::KeyMetadata;

use super::errors::JwkBuildErrors;

use super::jwk_builder::JwkBuilder;

impl<M> JwkBuilder<M>
where
    M: Holds + HoldsAlg + ModeOperations + JwkHolds<Held = Key<M>>,
{
    /// The JWK, its `kid` and `key_ops` judged by the rules of a read one: `key_ops` against
    /// its algorithm, and against what a key of its mode does under it. Its `alg` and `use` are
    /// its type: nothing set them, nothing judges them.
    ///
    /// ```
    /// use kauthnz_jose::jwa::Es256;
    ///
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jwk::KeyOp;
    ///
    /// use kauthnz_jose::key::Private;
    ///
    /// let jwk = Jwk::from_key(Key::<Private<Es256>>::generate()?)
    ///     .set_kid("2026-11")
    ///     .set_key_ops(&[KeyOp::Sign])
    ///     .build()?;
    ///
    /// assert_eq!(jwk.kid(), Some("2026-11"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// A public key does not sign:
    ///
    /// ```
    /// use kauthnz_jose::jwa::Es256;
    ///
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jwk::KeyOp;
    ///
    /// use kauthnz_jose::key::Private;
    ///
    /// let public = Key::<Private<Es256>>::generate()?.public();
    ///
    /// assert!(Jwk::from_key(public).set_key_ops(&[KeyOp::Sign]).build().is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn build(self) -> Result<Jwk<M>, JwkBuildErrors> {
        let kid = self.kid.map(Kid::read).transpose()?;

        let alg = M::ALG.map(|alg| KeyAlg::from(Algorithm::Signing(alg)));

        // `use` is not given: it is the one of `alg`, and given it could only change the error.
        let metadata = KeyMetadata::from_parts(alg, None, self.key_ops.as_deref())?;

        if let Some(key_ops) = metadata.key_ops() {
            let alg = alg.ok_or(FitErrors::NoAlgorithm)?;

            let done = M::operations(alg).ok_or(FitErrors::AlgAndKey)?;

            if !key_ops.fits(done) {
                return Err(FitErrors::KeyOpsAndKey.into());
            }
        }

        Ok(Jwk {
            kid,
            key_ops: metadata.key_ops().cloned(),
            #[cfg(feature = "x509")]
            certificates: None,

            held: self.key,
        })
    }
}
