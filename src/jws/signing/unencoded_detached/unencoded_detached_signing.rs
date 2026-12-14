use crate::jws::Signer;

use crate::jws::SigningErrors;

use crate::header::ProtectedHeader;

use crate::jws::UnencodedDetachedJws;

use crate::jws::signing::signed_parts::SignedParts;

use crate::jws::signing::signed_payload::SignedPayload;

/// The last step of a compact JWS whose payload is signed as it is and travels apart (RFC 7797):
/// the header and the payload are set, the key signs.
pub struct UnencodedDetachedSigning {
    header: ProtectedHeader,

    payload: Vec<u8>,
}

impl UnencodedDetachedSigning {
    pub(crate) fn new(header: ProtectedHeader, payload: Vec<u8>) -> Self {
        Self { header, payload }
    }

    /// `header..signature`, with `"b64": false` in the header and in its `crit`. Any byte of the
    /// payload is signed as it is: it never goes in the token, so nothing in it can break the
    /// form (RFC 7797 §5.2). An empty one is signed too.
    pub fn sign<S>(self, key: &S) -> Result<UnencodedDetachedJws, SigningErrors>
    where
        S: Signer,
    {
        let signed = SignedParts::sign(
            &self.header,
            SignedPayload::Unencoded(&self.payload),
            key,
            None,
        )?;

        Ok([signed.header.as_str(), &signed.signature].join(".."))
    }
}
