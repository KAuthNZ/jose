use crate::jws::Signer;

use crate::base64url::encode;

use crate::jws::SigningErrors;

use crate::header::ProtectedHeader;

use crate::jws::CompactDetachedJws;

use crate::jws::signing::signed_parts::SignedParts;

use crate::jws::signing::signed_payload::SignedPayload;

/// The last step of a compact JWS whose payload travels apart (RFC 7515 Appendix F): the header
/// and the payload are set, the key signs.
pub struct CompactDetachedSigning {
    header: ProtectedHeader,

    payload: Vec<u8>,
}

impl CompactDetachedSigning {
    pub(crate) fn new(header: ProtectedHeader, payload: Vec<u8>) -> Self {
        Self { header, payload }
    }

    /// `header..signature`: the payload is signed as in a compact JWS and left out of the token,
    /// so whoever verifies needs it. An empty one is signed too: the form is the same with it or
    /// without it.
    pub fn sign<S>(self, key: &S) -> Result<CompactDetachedJws, SigningErrors>
    where
        S: Signer,
    {
        let payload = encode(&self.payload);

        let signed =
            SignedParts::sign(&self.header, SignedPayload::Base64Url(&payload), key, None)?;

        Ok([signed.header.as_str(), &signed.signature].join(".."))
    }
}
