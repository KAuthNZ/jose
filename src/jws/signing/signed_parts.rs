use crate::base64url::encode;

use crate::jwk::PublicMembers;

use crate::header::ProtectedHeader;

use super::signer::Signer;

use super::header_json::header_json;

use super::signing_errors::SigningErrors;

use super::signed_payload::SignedPayload;

use super::signature_len::check_signature_len;

/// A JWS signed, each part in base64url: the protected header with the `alg` of the key, its `kid`
/// when the header names none, and its `jwk` when asked for, and the signature over it and the
/// payload. Each serialization puts together the parts it carries; the payload, the one that
/// carries it.
pub(crate) struct SignedParts {
    pub(crate) header: String,

    pub(crate) signature: String,
}

impl SignedParts {
    /// Nothing is signed when the header is refused, and no signature comes out that its alg can
    /// not have.
    pub(crate) fn sign<S>(
        header: &ProtectedHeader,
        payload: SignedPayload<'_>,
        key: &S,
        jwk: Option<&PublicMembers>,
    ) -> Result<Self, SigningErrors>
    where
        S: Signer,
    {
        let alg = key.alg();

        let header = encode(header_json(alg, key.kid(), jwk, payload.b64(), header)?.as_bytes());

        // JWS Signing Input (RFC 7515 §5.1, RFC 7797 §3).
        let input = [header.as_bytes(), payload.as_bytes()].join(&b'.');

        let signature = key.sign(&input)?;

        check_signature_len(alg, &signature)?;

        Ok(Self {
            header,
            signature: encode(&signature),
        })
    }
}
