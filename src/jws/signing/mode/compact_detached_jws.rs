/// A compact JWS without its payload, `header..signature` (RFC 7515 Appendix F). Only a name for
/// what the `String` holds.
pub type CompactDetachedJws = String;
