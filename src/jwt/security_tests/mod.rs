//! Tests written as an attacker: each one builds a JWT meant to be accepted when it should not be,
//! and checks that the crate refuses it. Each token is signed with a real key, so a refusal proves
//! the rule did it. Only what the unit tests of each piece and the security tests of JWS do not
//! attack already, and named after the known attack on a JWT library each one repeats.

mod claims;

mod confusion;

mod expectations;

mod support;
