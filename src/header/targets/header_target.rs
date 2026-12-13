use super::sealed::Sealed;

/// What the protected header is being built for: a serialization of a JWS (`ForCompact`,
/// `ForCompactDetached`, `ForUnencodedDetached`), which ends in a payload, or the `Signing` side of
/// a JWT, which ends in claims. Each defines its step after the header; this module knows none of
/// them. The header parameters are the same for all (RFC 7519 §5: the JOSE Header of a JWT).
pub trait HeaderTarget: Sealed {}
