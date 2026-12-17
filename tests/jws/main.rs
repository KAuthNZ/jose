//! JWS through its public API: a key that travels with its token end to end, the Wycheproof
//! vectors, and tests written as an attacker, one file for what each attacks. Each one builds a
//! token meant to be accepted when it should not be, and checks that it is refused (RFC 8725, the
//! security considerations of RFC 7515 and RFC 7797, and the known attacks on JOSE libraries:
//! McLean 2015, Wycheproof). Wherever it can be done, the token is signed with the real key: a
//! refusal then proves the rule did it, not a bad signature.

mod token;

mod header;

mod format;

mod support;

mod ed25519;

mod base64url;

mod confusion;

mod wycheproof;

mod embedded_jwk;
