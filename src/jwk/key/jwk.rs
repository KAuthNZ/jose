use std::fmt;

use crate::jwk::members::Kid;

use crate::jwk::members::KeyOps;

use crate::key::material::Duplicate;

#[cfg(feature = "x509")]
use crate::jwk::CertificateChain;

use super::jwk_holds::JwkHolds;

/// One JWK in a mode. `Jwk<Public>`, `Jwk<Private>` and `Jwk<Secret>` are read and judged, and
/// bound to no algorithm.
///
/// ```
/// use kauthnz_jose::jwk::Jwk;
///
/// // RFC 8037 A.2.
/// let jwk = Jwk::read_public(br#"{"kty": "OKP", "crv": "Ed25519", "kid": "2026-11",
///     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#)?;
///
/// assert_eq!(jwk.kid(), Some("2026-11"));
/// # Ok::<(), kauthnz_jose::jwk::JwkErrors>(())
/// ```
///
/// `Debug` and `PartialEq` only where what it holds has them: a public one, never a private or a
/// secret one.
pub struct Jwk<M>
where
    M: JwkHolds,
{
    pub(in crate::jwk) kid: Option<Kid>,

    pub(in crate::jwk) held: M::Held,

    /// What it was declared to do, kept: its type says `alg` and `use`, not this.
    pub(in crate::jwk) key_ops: Option<KeyOps>,

    /// Only with `x509`, and only ever on a public key: its `x5c`, the first certificate proven to
    /// carry it.
    #[cfg(feature = "x509")]
    pub(in crate::jwk) certificates: Option<CertificateChain>,
}

impl<M> Jwk<M>
where
    M: JwkHolds,
{
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_ref().map(Kid::as_str)
    }
}

/// Only where what it holds is public: a secret is copied by [`Jwk::duplicate`].
impl<M> Clone for Jwk<M>
where
    M: JwkHolds,
    M::Held: Clone,
{
    fn clone(&self) -> Self {
        Self {
            kid: self.kid.clone(),

            held: self.held.clone(),

            #[cfg(feature = "x509")]
            certificates: self.certificates.clone(),

            key_ops: self.key_ops.clone(),
        }
    }
}

impl<M> Jwk<M>
where
    M: JwkHolds,
    M::Held: Duplicate,
{
    /// A copy of a private or secret key, asked for by name: nothing copies one without saying
    /// so. Each copy is wiped on drop, as the original is.
    ///
    /// ```
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// // RFC 8037 A.1.
    /// let private = Jwk::read_private(br#"{"kty": "OKP", "crv": "Ed25519",
    ///     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    ///     "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#)?;
    ///
    /// let copy = private.duplicate();
    /// # Ok::<(), kauthnz_jose::jwk::JwkErrors>(())
    /// ```
    ///
    /// Not `Clone`:
    ///
    /// ```compile_fail,E0599
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// // RFC 8037 A.1.
    /// let private = Jwk::read_private(br#"{"kty": "OKP", "crv": "Ed25519",
    ///     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    ///     "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#)?;
    ///
    /// let copy = private.clone();
    /// # Ok::<(), kauthnz_jose::jwk::JwkErrors>(())
    /// ```
    pub fn duplicate(&self) -> Self {
        Self {
            kid: self.kid.clone(),

            #[cfg(feature = "x509")]
            certificates: self.certificates.clone(),

            held: self.held.duplicate(),

            key_ops: self.key_ops.clone(),
        }
    }
}

/// Only where what it holds has it, as [`Clone`]: a secret is never printed.
impl<M> fmt::Debug for Jwk<M>
where
    M: JwkHolds,
    M::Held: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut jwk = f.debug_struct("Jwk");

        jwk.field("kid", &self.kid).field("key_ops", &self.key_ops);

        #[cfg(feature = "x509")]
        jwk.field("certificates", &self.certificates);

        jwk.field("held", &self.held).finish()
    }
}

impl<M> PartialEq for Jwk<M>
where
    M: JwkHolds,
    M::Held: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        let same =
            self.kid == other.kid && self.key_ops == other.key_ops && self.held == other.held;

        #[cfg(feature = "x509")]
        let same = same && self.certificates == other.certificates;

        same
    }
}

impl<M> Eq for Jwk<M>
where
    M: JwkHolds,
    M::Held: Eq,
{
}
