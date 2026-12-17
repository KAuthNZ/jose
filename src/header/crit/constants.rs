/// The names RFC 7515 §4.1 registers for JWS, which `crit` can't list (§4.1.11). JWA registers
/// none for JWS. `b64` is not here: RFC 7797 §6 asks `crit` to list it.
pub(crate) const JWS_REGISTERED_PARAMS: [&str; 11] = [
    "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit",
];
