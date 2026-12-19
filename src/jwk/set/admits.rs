use crate::key::Public;

use crate::jwa::Algorithm;

use crate::jwk::members::KeyAlg;

use super::jwk_set::JwkSet;

impl JwkSet<Public> {
    /// Whether some key of the set may be used with `alg`, as its `kty`, curve, `alg`, `use` and
    /// `key_ops` allow: what a registration checks against the algorithms a client declares,
    /// before any token names a `kid`. Which key it is stays unsaid: a key is still taken out by
    /// its `kid` alone, never tried.
    ///
    /// ```
    /// use kauthnz_jose::jwk::JwkSet;
    ///
    /// use kauthnz_jose::jwa::Algorithm;
    ///
    /// use kauthnz_jose::jwa::SigningAlgorithm;
    ///
    /// use kauthnz_jose::jwa::KeyManagementAlgorithm;
    ///
    /// // The EC key of RFC 7517 A.1, declared for encryption.
    /// let set = JwkSet::read_public(br#"{"keys": [
    ///     {"kty": "EC", "crv": "P-256", "use": "enc", "kid": "1",
    ///         "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
    ///         "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}
    /// ]}"#)?;
    ///
    /// assert!(set.admits(Algorithm::KeyManagement(KeyManagementAlgorithm::EcdhEs)));
    ///
    /// assert!(!set.admits(Algorithm::Signing(SigningAlgorithm::Es256)));
    /// # Ok::<(), kauthnz_jose::jwk::JwkSetErrors>(())
    /// ```
    pub fn admits(&self, alg: Algorithm) -> bool {
        let alg = KeyAlg::from(alg);

        self.keys
            .iter()
            .any(|key| key.held.candidates.contains(alg))
    }
}
