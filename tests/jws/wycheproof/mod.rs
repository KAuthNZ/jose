//! The vectors of Wycheproof (C2SP) in `testdata/wycheproof`, each file run whole: a key enters
//! as a JWK, the way it reaches this crate, and every test of the file is checked.

mod support;

mod ed25519;

mod rsa;

mod hmac;

mod ecdsa;

#[cfg(feature = "ml-dsa")]
mod ml_dsa;

mod json_web_signature;
