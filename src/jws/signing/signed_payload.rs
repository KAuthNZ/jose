/// The payload as the JWS Signing Input holds it (RFC 7797 §3). One value decides both the input
/// and the `b64` of the header, so the two can not disagree.
pub(crate) enum SignedPayload<'a> {
    /// Already in base64url: a serialization that carries it encodes it once.
    Base64Url(&'a str),

    /// As it is, with `"b64": false` in the header.
    Unencoded(&'a [u8]),
}

impl SignedPayload<'_> {
    /// The value of `b64` in the header.
    pub(crate) fn b64(&self) -> bool {
        matches!(self, Self::Base64Url(_))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Base64Url(encoded) => encoded.as_bytes(),

            Self::Unencoded(payload) => payload,
        }
    }
}
