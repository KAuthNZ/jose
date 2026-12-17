/// The registered claim names of RFC 7519 §4.1. An extra claim can't take one: each has its own
/// type, and an extra one would write it a second time or with another type.
pub(super) const REGISTERED_CLAIMS: [&str; 7] = ["iss", "sub", "aud", "exp", "nbf", "iat", "jti"];
