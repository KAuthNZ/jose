use crate::jws::Jws;

use crate::jws::JwsBuilder;

use super::compact::UnverifiedCompact;

use super::compact_errors::CompactErrors;

use super::compact_detached::UnverifiedCompactDetached;

use super::unencoded_detached::UnverifiedUnencodedDetached;

/// The side of a JWS being opened, before its serialization is chosen: the token, untouched.
#[derive(Debug)]
pub struct Verifying<'t>(&'t str);

impl Jws {
    /// A JWS to verify, as it came: nothing is read until its serialization is chosen, as when
    /// one is made. The key verifies last, and the `alg` is the one of its type, never the one the
    /// token says (RFC 8725 §3.1).
    ///
    /// ```
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jwa::Hs256;
    ///
    /// use kauthnz_jose::key::Secret;
    ///
    /// let key = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32])?;
    ///
    /// let token = Jws::signer()
    ///     .compact()
    ///     .payload(r#"{"iss":"https://issuer.example"}"#)
    ///     .sign(&key)?;
    ///
    /// let jws = Jws::verifier(&token).compact()?.verify(&key)?;
    ///
    /// assert_eq!(jws.payload().as_bytes(), br#"{"iss":"https://issuer.example"}"#);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn verifier(token: &str) -> JwsBuilder<Verifying<'_>> {
        JwsBuilder::new(Verifying(token))
    }
}

impl<'t> JwsBuilder<Verifying<'t>> {
    /// JWS Compact Serialization (RFC 7515 §7.1) with the payload inside:
    /// `header.payload.signature`. Read and checked in shape, NOT verified.
    pub fn compact(self) -> Result<UnverifiedCompact<'t>, CompactErrors> {
        UnverifiedCompact::read(self.into_side().0)
    }

    /// The compact serialization without its payload (RFC 7515 Appendix F): `header..signature`.
    /// Read and checked in shape, NOT verified: the payload comes apart, given before the header.
    pub fn compact_detached(self) -> Result<UnverifiedCompactDetached<'t>, CompactErrors> {
        UnverifiedCompactDetached::read(self.into_side().0)
    }

    /// As [`compact_detached`](Self::compact_detached), with the payload signed as it is and
    /// `"b64": false` in the header (RFC 7797): `header..signature`.
    pub fn unencoded_detached(self) -> Result<UnverifiedUnencodedDetached<'t>, CompactErrors> {
        UnverifiedUnencodedDetached::read(self.into_side().0)
    }
}
