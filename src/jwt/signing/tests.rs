use serde_json::json;

use std::time::Duration;

use crate::jwt::Jwt;

use crate::key::Key;

use crate::base64url;

use crate::jwa::Hs256;

use crate::jwt::JwtId;

use crate::key::Secret;

use crate::jwt::Issuer;

use crate::jwt::Subject;

use crate::jwt::Audience;

use crate::jwt::ClaimName;

use crate::jwt::NumericDate;

use crate::jwt::ExtraClaimErrors;

use crate::jwt::JwtSigningErrors;

use crate::jwt::NumericDateErrors;

fn key() -> Key<Secret<Hs256>> {
    Key::from_bytes(&[0x2a; 32]).unwrap()
}

fn date(secs: u64) -> NumericDate {
    NumericDate::new(secs).unwrap()
}

/// The `exp` the token was signed with, read back.
fn exp_of(token: &str) -> Option<NumericDate> {
    Jwt::verifier(token).unwrap().claims().exp()
}

/// What the signer writes is what the verifier reads: each registered claim with its type, and an
/// extra one as it was given.
#[test]
fn every_claim_is_read_back_as_it_was_signed() {
    let audience = Audience::many(["https://rs.example", "urn:rs"]).unwrap();

    let cnf = json!({ "jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" });

    let token = Jwt::signer()
        .claims()
        .issuer(Issuer::new("https://as.example").unwrap())
        .subject(Subject::new("alice").unwrap())
        .audience(audience.clone())
        .expiration_time(date(1_900_000_000))
        .not_before(date(1_700_000_000))
        .issued_at(date(1_700_000_001))
        .jwt_id(JwtId::new("4f1g").unwrap())
        .extra("cnf", cnf.clone())
        .unwrap()
        .sign(&key())
        .unwrap();

    let claims = Jwt::verifier(&token).unwrap().claims();

    assert_eq!(claims.iss().map(Issuer::as_str), Some("https://as.example"));
    assert_eq!(claims.sub().map(Subject::as_str), Some("alice"));
    assert_eq!(claims.aud(), Some(&audience));
    assert_eq!(claims.exp(), Some(date(1_900_000_000)));
    assert_eq!(claims.nbf(), Some(date(1_700_000_000)));
    assert_eq!(claims.iat(), Some(date(1_700_000_001)));
    assert_eq!(claims.jti().map(JwtId::as_str), Some("4f1g"));
    assert_eq!(claims.extra().get("cnf"), Some(&cnf));
}

/// The claims set is written as serde_json writes the same object: in the order of the names,
/// without whitespace, each name and value escaped as JSON escapes it.
#[test]
fn the_claims_set_is_written_as_serde_json_writes_it() {
    let token = Jwt::signer()
        .claims()
        .issuer(Issuer::new("https://as.example").unwrap())
        .subject(Subject::new("alice").unwrap())
        .audience(Audience::many(["https://rs.example", "urn:rs"]).unwrap())
        .expiration_time(date(1_900_000_000))
        .not_before(date(1_700_000_000))
        .issued_at(date(1_700_000_001))
        .jwt_id(JwtId::new("4f1g").unwrap())
        .extra(
            "cnf",
            json!({ "jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" }),
        )
        .unwrap()
        .extra("acr", json!(["a \"b\" \\ c\n", 2, false]))
        .unwrap()
        .extra_dynamic("x\"y", 1)
        .unwrap()
        .sign(&key())
        .unwrap();

    let expected = json!({
        "iss": "https://as.example",
        "sub": "alice",
        "aud": ["https://rs.example", "urn:rs"],
        "exp": 1_900_000_000,
        "nbf": 1_700_000_000,
        "iat": 1_700_000_001,
        "jti": "4f1g",
        "cnf": { "jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" },
        "acr": ["a \"b\" \\ c\n", 2, false],
        "x\"y": 1,
    });

    let payload = token.split('.').nth(1).unwrap();

    assert_eq!(
        base64url::decode(payload).unwrap(),
        expected.to_string().into_bytes()
    );
}

/// FAPI 2.0 takes the `aud` of a client assertion only as a string: the form given is the form
/// signed, never an array of one in its place, nor the other way around.
#[test]
fn aud_is_signed_in_the_form_it_was_given() {
    for audience in [
        Audience::single("https://as.example").unwrap(),
        Audience::many(["https://as.example"]).unwrap(),
    ] {
        let token = Jwt::signer()
            .claims()
            .audience(audience.clone())
            .sign(&key())
            .unwrap();

        assert_eq!(
            Jwt::verifier(&token).unwrap().claims().aud(),
            Some(&audience)
        );
    }
}

/// RFC 7519 §4.1.6: with no `iat` given, the clock of the system when it is signed says when it was
/// issued.
#[test]
fn without_an_iat_the_clock_at_signing_gives_it() {
    let before = NumericDate::now().unwrap();

    let token = Jwt::signer().claims().sign(&key()).unwrap();

    let after = NumericDate::now().unwrap();

    let iat = Jwt::verifier(&token).unwrap().claims().iat().unwrap();

    assert!(before <= iat && iat <= after);
}

/// The `exp` of `expires_in` counts from the `iat`, the one given or the clock of the system read
/// once, so it is exactly that long after it.
#[test]
fn expires_in_counts_from_the_iat() {
    let hour = Duration::from_secs(3_600);

    let given = Jwt::signer()
        .claims()
        .issued_at(date(1_700_000_000))
        .expires_in(hour)
        .unwrap()
        .sign(&key())
        .unwrap();

    assert_eq!(exp_of(&given), Some(date(1_700_003_600)));

    let now = Jwt::signer()
        .claims()
        .expires_in(hour)
        .unwrap()
        .sign(&key())
        .unwrap();

    let claims = Jwt::verifier(&now).unwrap().claims();

    assert_eq!(
        claims.exp().map(NumericDate::as_secs),
        claims.iat().map(|iat| iat.as_secs() + 3_600)
    );
}

/// `expiration_time` and `expires_in` both set `exp`: the last one set is the one signed.
#[test]
fn the_last_of_expiration_time_and_expires_in_sets_exp() {
    let absolute_last = Jwt::signer()
        .claims()
        .issued_at(date(1_700_000_000))
        .expires_in(Duration::from_secs(60))
        .unwrap()
        .expiration_time(date(1_900_000_000))
        .sign(&key())
        .unwrap();

    assert_eq!(exp_of(&absolute_last), Some(date(1_900_000_000)));

    let relative_last = Jwt::signer()
        .claims()
        .issued_at(date(1_700_000_000))
        .expiration_time(date(1_900_000_000))
        .expires_in(Duration::from_secs(60))
        .unwrap()
        .sign(&key())
        .unwrap();

    assert_eq!(exp_of(&relative_last), Some(date(1_700_000_060)));
}

/// An `exp` past 9999 is refused as `expires_in` counts it, one past what a `u64` holds too: never
/// wrapped around to a date that already came.
#[test]
fn an_exp_past_9999_is_refused() {
    let refusal = |lifetime: Duration| {
        Jwt::signer()
            .claims()
            .issued_at(date(253_402_300_798))
            .expires_in(lifetime)
            .err()
    };

    assert_eq!(refusal(Duration::from_secs(1)), None);

    for lifetime in [Duration::from_secs(2), Duration::from_secs(u64::MAX)] {
        assert_eq!(
            refusal(lifetime),
            Some(JwtSigningErrors::Exp(NumericDateErrors::OutOfRange))
        );
    }
}

/// The `nbf` of `not_before_in` counts from the `iat`, the one given or the clock of the system
/// read once. Zero is the `iat` itself, and the `exp` of `expires_in` after it counts from there.
#[test]
fn not_before_in_counts_from_the_iat() {
    let given = Jwt::signer()
        .claims()
        .issued_at(date(1_700_000_000))
        .not_before_in(Duration::from_secs(30))
        .unwrap()
        .sign(&key())
        .unwrap();

    assert_eq!(
        Jwt::verifier(&given).unwrap().claims().nbf(),
        Some(date(1_700_000_030))
    );

    let now = Jwt::signer()
        .claims()
        .not_before_in(Duration::ZERO)
        .unwrap()
        .expires_in(Duration::from_secs(300))
        .unwrap()
        .sign(&key())
        .unwrap();

    let claims = Jwt::verifier(&now).unwrap().claims();

    let iat = claims.iat().map(NumericDate::as_secs);

    assert_eq!(claims.nbf().map(NumericDate::as_secs), iat);

    assert_eq!(
        claims.exp().map(NumericDate::as_secs),
        iat.map(|iat| iat + 300)
    );
}

/// An `nbf` past 9999 is refused as `not_before_in` counts it, one past what a `u64` holds too:
/// wrapped around, it would be a date that already came, and the token valid at once.
#[test]
fn an_nbf_past_9999_is_refused() {
    let refusal = |delay: Duration| {
        Jwt::signer()
            .claims()
            .issued_at(date(253_402_300_798))
            .not_before_in(delay)
            .err()
    };

    assert_eq!(refusal(Duration::from_secs(1)), None);

    for delay in [Duration::from_secs(2), Duration::from_secs(u64::MAX)] {
        assert_eq!(
            refusal(delay),
            Some(JwtSigningErrors::Nbf(NumericDateErrors::OutOfRange))
        );
    }
}

/// RFC 7519 §4.1.4, §4.1.5: a token is valid from its `nbf` and before its `exp`, so how long it is
/// valid counts from its `nbf`: five minutes from an hour on, not five minutes from now.
#[test]
fn expires_in_counts_from_the_nbf() {
    let token = Jwt::signer()
        .claims()
        .issued_at(date(1_700_000_000))
        .not_before_in(Duration::from_secs(3_600))
        .unwrap()
        .expires_in(Duration::from_secs(300))
        .unwrap()
        .sign(&key())
        .unwrap();

    assert_eq!(exp_of(&token), Some(date(1_700_003_900)));
}

/// RFC 7519 §4.1.4, §4.1.5: with its `nbf` at or after its `exp` there is no instant it is valid
/// at, so it is never signed, however both were set: an `nbf` set after `expires_in` counted the
/// `exp` from the `iat` included.
#[test]
fn a_token_never_valid_is_refused() {
    let window = |nbf: u64, exp: u64| {
        Jwt::signer()
            .claims()
            .not_before(date(nbf))
            .expiration_time(date(exp))
            .sign(&key())
            .err()
    };

    assert_eq!(window(1_700_000_000, 1_700_000_001), None);

    assert_eq!(
        window(1_700_000_000, 1_700_000_000),
        Some(JwtSigningErrors::NeverValid)
    );

    assert_eq!(
        window(1_700_000_001, 1_700_000_000),
        Some(JwtSigningErrors::NeverValid)
    );

    let nbf_last = Jwt::signer()
        .claims()
        .issued_at(date(1_700_000_000))
        .expires_in(Duration::from_secs(300))
        .unwrap()
        .not_before_in(Duration::from_secs(3_600))
        .unwrap()
        .sign(&key())
        .err();

    assert_eq!(nbf_last, Some(JwtSigningErrors::NeverValid));
}

/// Each extra claim is checked against those set before it, whichever setter set each.
#[test]
fn an_extra_claim_set_twice_is_refused_when_set_again() {
    let refused = Jwt::signer()
        .claims()
        .extra("tenant", "acme")
        .unwrap()
        .extra_dynamic("tenant", "evil")
        .err();

    assert_eq!(
        refused,
        Some(ExtraClaimErrors::Duplicate(ClaimName::Dynamic))
    );
}
