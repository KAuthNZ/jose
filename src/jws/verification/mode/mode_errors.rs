use std::fmt;

/// A well-formed JWS, but not of the mode you chose: its payload inside or not, and its `b64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeErrors {
    /// `header..signature`: the form of a detached payload (RFC 7515 Appendix F).
    DetachedPayload,

    /// `header.payload.signature`: the payload is inside, not detached.
    AttachedPayload,

    /// `b64: false` (RFC 7797 §3): the payload was signed as it is. This library signs and reads
    /// one only detached, with `unencoded_detached`; RFC 7797 §5.2 allows it inside the token too.
    UnencodedPayload,

    /// No `b64: false` (RFC 7797 §3): the payload was signed base64url-encoded, not as it is.
    EncodedPayload,
}

impl fmt::Display for ModeErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DetachedPayload => "the payload is detached, not in the token",

            Self::AttachedPayload => "the payload is in the token, not detached",

            Self::UnencodedPayload => "`b64` is false: the payload is unencoded",

            Self::EncodedPayload => "`b64` is not false: the payload is encoded",
        })
    }
}

impl std::error::Error for ModeErrors {}
