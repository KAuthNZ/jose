use std::time::Duration;

use crate::jws::Jws;

use crate::jwt::Jwt;

use crate::key::Key;

use crate::jwa::Hs256;

use crate::key::Secret;

use crate::jwt::Audience;

use crate::jwt::NumericDate;

use crate::jws::VerifierErrors;

use crate::jws::VerificationErrors;

use crate::jwt::JwtVerificationErrors;

use crate::jwt::ClaimsExpectationErrors;

fn key() -> Key<Secret<Hs256>> {
    Key::from_bytes(&[0x2a; 32]).unwrap()
}

/// Of the same alg, and never the one that signed.
fn other_key() -> Key<Secret<Hs256>> {
    Key::from_bytes(&[0x2b; 32]).unwrap()
}

fn signed(claims: &str) -> String {
    Jws::signer()
        .compact()
        .payload(claims)
        .sign(&key())
        .unwrap()
}

/// What verifying refuses, expecting `urn:rs` as the audience.
fn refusal(token: &str, key: &Key<Secret<Hs256>>) -> Option<JwtVerificationErrors> {
    Jwt::verifier(token)
        .unwrap()
        .claims()
        .audience(Audience::single("urn:rs").unwrap())
        .headers()
        .verify(key)
        .err()
}

/// The claims are judged before the signature, so a token they refuse costs no cryptography, a
/// forged one included.
#[test]
fn the_claims_refuse_before_the_signature_is_checked() {
    assert_eq!(
        refusal(&signed(r#"{"aud":"urn:rs","exp":1}"#), &other_key()),
        Some(JwtVerificationErrors::Claims(
            ClaimsExpectationErrors::Expired
        ))
    );
}

/// An extension nobody understood may change what the claims mean, so `crit` is judged before
/// them (RFC 7515 §4.1.11).
#[test]
fn crit_is_judged_before_the_claims() {
    let token = Jws::signer()
        .compact()
        .headers()
        .critical_param("policy", "p")
        .payload(r#"{"aud":"urn:other"}"#)
        .sign(&key())
        .unwrap();

    assert_eq!(
        refusal(&token, &key()),
        Some(JwtVerificationErrors::Token(
            VerificationErrors::CritNotUnderstood
        ))
    );
}

/// The instant given is the one `exp` and `nbf` are judged at, not the clock of the system, by
/// which a token that expired in 1970 is refused.
#[test]
fn the_instant_given_judges_exp_and_nbf() {
    let token = signed(r#"{"aud":"urn:rs","nbf":5,"exp":10}"#);

    let refusal_at = |secs| {
        Jwt::verifier(&token)
            .unwrap()
            .claims()
            .audience(Audience::single("urn:rs").unwrap())
            .at(NumericDate::new(secs).unwrap())
            .headers()
            .verify(&key())
            .err()
    };

    assert_eq!(refusal_at(5), None);

    assert_eq!(
        refusal_at(4),
        Some(JwtVerificationErrors::Claims(
            ClaimsExpectationErrors::NotYetValid
        ))
    );

    assert_eq!(
        refusal_at(10),
        Some(JwtVerificationErrors::Claims(
            ClaimsExpectationErrors::Expired
        ))
    );
}

/// The leeway given is the one the dates are judged with: two seconds past its `exp`, the token is
/// refused without one and taken with five.
#[test]
fn the_leeway_given_judges_exp_and_nbf() {
    let token = signed(r#"{"aud":"urn:rs","exp":10}"#);

    let refusal_with = |secs| {
        Jwt::verifier(&token)
            .unwrap()
            .claims()
            .audience(Audience::single("urn:rs").unwrap())
            .at(NumericDate::new(12).unwrap())
            .leeway(Duration::from_secs(secs))
            .unwrap()
            .headers()
            .verify(&key())
            .err()
    };

    assert_eq!(
        refusal_with(0),
        Some(JwtVerificationErrors::Claims(
            ClaimsExpectationErrors::Expired
        ))
    );

    assert_eq!(refusal_with(5), None);
}

/// Claims all as expected never stand in for the signature: another key of the same alg refuses
/// the token they come in.
#[test]
fn claims_as_expected_still_need_the_signature() {
    let token = signed(r#"{"aud":"urn:rs"}"#);

    assert_eq!(
        refusal(&token, &other_key()),
        Some(JwtVerificationErrors::Token(VerificationErrors::Verifier(
            VerifierErrors::InvalidSignature
        )))
    );
    assert_eq!(refusal(&token, &key()), None);
}
