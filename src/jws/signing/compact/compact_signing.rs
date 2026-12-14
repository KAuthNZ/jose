use crate::jws::Signer;

use crate::jwk::Publishes;

use crate::jws::CompactJws;

use crate::base64url::encode;

use crate::jws::SigningErrors;

use crate::jwk::PublicMembers;

use crate::header::ProtectedHeader;

use crate::jws::signing::signed_parts::SignedParts;

use crate::jws::signing::signed_payload::SignedPayload;

/// The last step of a compact JWS (RFC 7515 §7.1): the header and the payload are set, the key
/// signs.
pub struct CompactSigning {
    header: ProtectedHeader,

    payload: Vec<u8>,
}

impl CompactSigning {
    pub(crate) fn new(header: ProtectedHeader, payload: Vec<u8>) -> Self {
        Self { header, payload }
    }

    /// `header.payload.signature`, each in base64url, with the `alg` of the key in the header.
    /// Nothing is signed when the header or the payload is refused, and no token comes out with a
    /// signature its alg can not have.
    pub fn sign<S>(self, key: &S) -> Result<CompactJws, SigningErrors>
    where
        S: Signer,
    {
        self.sign_with(key, None)
    }

    /// As [`sign`](Self::sign), with the public key of `key` in the header as its `jwk` (RFC 7515
    /// §4.1.3): its public members and nothing else, taken from the key that signs, so it is the
    /// one that verifies the token. Only a key with a public side: a secret has none to give.
    ///
    /// ```
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// use kauthnz_jose::jwa::Ed25519;
    ///
    /// // RFC 8037 A.1, and the thumbprint of its public key, A.3.
    /// let jwk = Jwk::read_private(br#"{"kty": "OKP", "crv": "Ed25519",
    ///     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    ///     "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#)?
    ///     .bind::<Ed25519>()?;
    ///
    /// let token = Jws::signer()
    ///     .compact()
    ///     .payload("Example of Ed25519 signing")
    ///     .sign_embedding_jwk(jwk.key())?;
    ///
    /// let headers = Jws::verifier(&token).compact()?.headers();
    ///
    /// assert_eq!(
    ///     headers.jwk().map(|jwk| jwk.thumbprint().to_string()).as_deref(),
    ///     Some("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k")
    /// );
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// ```compile_fail,E0277
    /// use kauthnz_jose::key::Key;
    ///
    /// use kauthnz_jose::jws::Jws;
    ///
    /// use kauthnz_jose::jwa::Hs256;
    ///
    /// use kauthnz_jose::key::Secret;
    ///
    /// let key = Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32]).unwrap();
    ///
    /// let _ = Jws::signer().compact().payload("{}").sign_embedding_jwk(&key);
    /// ```
    pub fn sign_embedding_jwk<S>(self, key: &S) -> Result<CompactJws, SigningErrors>
    where
        S: Signer + Publishes,
    {
        self.sign_with(key, Some(&key.public_members()))
    }

    fn sign_with<S>(self, key: &S, jwk: Option<&PublicMembers>) -> Result<CompactJws, SigningErrors>
    where
        S: Signer,
    {
        // `header..signature` is the form of a detached one (RFC 7515 Appendix F).
        if self.payload.is_empty() {
            return Err(SigningErrors::EmptyPayload);
        }

        let payload = encode(&self.payload);

        let signed = SignedParts::sign(&self.header, SignedPayload::Base64Url(&payload), key, jwk)?;

        Ok([signed.header.as_str(), &payload, &signed.signature].join("."))
    }
}
