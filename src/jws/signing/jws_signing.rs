use crate::jws::Jws;

use crate::jws::JwsBuilder;

use super::compact::CompactBuilder;

use super::compact_detached::CompactDetachedBuilder;

use super::unencoded_detached::UnencodedDetachedBuilder;

/// The side of a JWS being made, before its serialization is chosen: nothing exists yet.
#[derive(Debug)]
pub struct Signing(());

impl Jws {
    /// A JWS to sign: the serialization first, as when one is read, then the header and the
    /// payload; the key signs last, and the `alg` of the header is the one of its type.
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
    ///     .headers()
    ///     .kid("2026-12")
    ///     .payload(r#"{"iss":"https://issuer.example"}"#)
    ///     .sign(&key)?;
    ///
    /// // {"alg":"HS256","kid":"2026-12"}
    /// assert!(token.starts_with("eyJhbGciOiJIUzI1NiIsImtpZCI6IjIwMjYtMTIifQ."));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn signer() -> JwsBuilder<Signing> {
        JwsBuilder::new(Signing(()))
    }
}

impl JwsBuilder<Signing> {
    /// JWS Compact Serialization (RFC 7515 §7.1): `header.payload.signature`.
    pub fn compact(self) -> CompactBuilder {
        CompactBuilder::new()
    }

    /// The compact serialization without its payload (RFC 7515 Appendix F): `header..signature`.
    /// Whoever verifies gets the payload apart.
    pub fn compact_detached(self) -> CompactDetachedBuilder {
        CompactDetachedBuilder::new()
    }

    /// As [`compact_detached`](Self::compact_detached), with the payload signed as it is and
    /// `"b64": false` in the header (RFC 7797): `header..signature`.
    pub fn unencoded_detached(self) -> UnencodedDetachedBuilder {
        UnencodedDetachedBuilder::new()
    }
}
