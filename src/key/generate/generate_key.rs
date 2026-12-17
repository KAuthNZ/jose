use super::super::Key;

use super::generates::Generates;

use super::errors::GenerateErrors;

impl<M> Key<M>
where
    M: Generates,
{
    /// A new key for the algorithm of `M`, from the randomness of the operating system. Only the
    /// key: a `kid` is a member of the JWK it may go in.
    ///
    /// ```
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jwa::Es256;
    ///
    /// use kauthnz_jose::key::Private;
    ///
    /// let signer = Key::<Private<Es256>>::generate()?;
    ///
    /// let verifier = signer.public();
    /// # Ok::<(), kauthnz_jose::key::GenerateErrors>(())
    /// ```
    ///
    /// Never a public one alone: it is the public side of a private one.
    ///
    /// ```compile_fail,E0599
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jwa::Es256;
    ///
    /// use kauthnz_jose::key::Public;
    ///
    /// let verifier = Key::<Public<Es256>>::generate()?;
    /// # Ok::<(), kauthnz_jose::key::GenerateErrors>(())
    /// ```
    pub fn generate() -> Result<Self, GenerateErrors> {
        M::generated()
    }
}
