/// Names a custom header parameter can't use: every name registered for JWS (RFC 7515 §4.1),
/// `b64` (RFC 7797 §3) and those that JWE and JWA define (RFC 7516 §4.1, RFC 7518 §4.6.1,
/// §4.7.1, §4.8.1), which mean nothing in a JWS and could be misread by a receiver.
pub(crate) const RESERVED_HEADER_PARAMS: [&str; 21] = [
    "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit", "b64",
    "enc", "zip", "epk", "apu", "apv", "iv", "tag", "p2s", "p2c",
];

/// The protected header, its JSON once decoded: 16 KiB, room for the keys and certificate chains
/// of the post-quantum algorithms. The encoded form is checked against its length first.
pub(crate) const MAX_HEADER_LEN: usize = 16 * 1024;
