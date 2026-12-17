use std::time::Duration;

use serde_json::json;

use super::Claims;

use super::Expected;

use crate::jwt::Issuer;

use crate::jwt::Leeway;

use crate::jwt::Subject;

use crate::jwt::Audience;

use crate::jws::Unverified;

use crate::jwt::NumericDate;

use super::ClaimsExpectationErrors;

fn read(text: &str) -> Claims<Unverified> {
    Claims::read(text.as_bytes()).unwrap()
}

#[test]
fn each_registered_claim_lands_in_its_own() {
    let claims = read(
        r#"{"iss":"https://as.example","sub":"alice","aud":"rs","exp":5,"nbf":4,"iat":3,"jti":"id","tenant":"acme"}"#,
    );

    assert_eq!(
        claims.iss().map(|iss| iss.as_str()),
        Some("https://as.example")
    );
    assert_eq!(claims.sub().map(|sub| sub.as_str()), Some("alice"));
    assert_eq!(
        claims.aud().map(|aud| aud.values()),
        Some(&["rs".to_owned()][..])
    );
    assert_eq!(claims.exp().map(|exp| exp.as_secs()), Some(5));
    assert_eq!(claims.nbf().map(|nbf| nbf.as_secs()), Some(4));
    assert_eq!(claims.iat().map(|iat| iat.as_secs()), Some(3));
    assert_eq!(claims.jti().map(|jti| jti.as_str()), Some("id"));
    assert_eq!(
        claims.extra(),
        json!({ "tenant": "acme" }).as_object().unwrap()
    );
}

#[test]
fn an_extra_claim_that_is_null_is_no_claim_and_a_null_inside_one_is_kept() {
    let claims = read(r#"{"cnf":null,"act":{"sub":null}}"#);

    assert_eq!(
        claims.extra(),
        json!({ "act": { "sub": null } }).as_object().unwrap()
    );
}

fn expecting_nothing() -> Claims<Expected> {
    Claims::<Expected>::new()
}

/// `claims` judged at the instant `secs`, or by the clock of the system without one.
fn dated(claims: &str, secs: Option<u64>) -> Result<(), ClaimsExpectationErrors> {
    read(claims).check_dates(
        secs.map(|secs| NumericDate::new(secs).unwrap()),
        Leeway::default(),
    )
}

/// `claims` judged at the instant `secs` with a leeway of `leeway` seconds.
fn lenient(claims: &str, secs: u64, leeway: u64) -> Result<(), ClaimsExpectationErrors> {
    read(claims).check_dates(
        Some(NumericDate::new(secs).unwrap()),
        Leeway::new(Duration::from_secs(leeway)).unwrap(),
    )
}

fn judged(claims: &str, expected: &Claims<Expected>) -> Result<(), ClaimsExpectationErrors> {
    read(claims).check(expected)
}

/// RFC 7519 §4.1.3: an `aud` that came names you or refuses the token, even when nothing was
/// asked of it; one name of yours among its names is enough.
#[test]
fn an_aud_that_came_names_you_or_refuses_the_token() {
    let mut ours = Claims::<Expected>::new();

    ours.audience(Audience::many(["https://rs.example", "urn:rs"]).unwrap());

    assert_eq!(
        judged(r#"{"aud":"urn:rs"}"#, &expecting_nothing()),
        Err(ClaimsExpectationErrors::AudNotExpected)
    );
    assert_eq!(
        judged("{}", &ours),
        Err(ClaimsExpectationErrors::AudMissing)
    );
    assert_eq!(
        judged(r#"{"aud":["urn:other","urn:else"]}"#, &ours),
        Err(ClaimsExpectationErrors::AudMismatch)
    );
    assert_eq!(judged(r#"{"aud":["urn:other","urn:rs"]}"#, &ours), Ok(()));
    assert_eq!(judged("{}", &expecting_nothing()), Ok(()));
}

/// Stricter than RFC 7519 §4.1.1, which leaves `iss` to the application: one that came is never
/// left unchecked. Compared as RFC 7519 §2 says, with no canonicalization: case counts.
#[test]
fn an_iss_that_came_is_never_left_unchecked() {
    let mut ours = Claims::<Expected>::new();

    ours.issuer(Issuer::new("https://as.example").unwrap());

    assert_eq!(
        judged(r#"{"iss":"https://evil.example"}"#, &expecting_nothing()),
        Err(ClaimsExpectationErrors::IssNotExpected)
    );
    assert_eq!(
        judged("{}", &ours),
        Err(ClaimsExpectationErrors::IssMissing)
    );
    assert_eq!(
        judged(r#"{"iss":"https://AS.example"}"#, &ours),
        Err(ClaimsExpectationErrors::IssMismatch)
    );
    assert_eq!(judged(r#"{"iss":"https://as.example"}"#, &ours), Ok(()));
}

/// `sub` names the subject of one token: nothing is asked of it unless you name one.
#[test]
fn sub_is_compared_only_when_you_name_one() {
    let mut alice = Claims::<Expected>::new();

    alice.subject(Subject::new("alice").unwrap());

    assert_eq!(judged(r#"{"sub":"mallory"}"#, &expecting_nothing()), Ok(()));
    assert_eq!(
        judged(r#"{"sub":"mallory"}"#, &alice),
        Err(ClaimsExpectationErrors::SubMismatch)
    );
    assert_eq!(
        judged("{}", &alice),
        Err(ClaimsExpectationErrors::SubMissing)
    );
}

/// RFC 7519 §4.1.4: the instant must be before `exp`, so at `exp` itself the token has expired.
#[test]
fn at_its_exp_a_token_has_expired() {
    assert_eq!(dated(r#"{"exp":10}"#, Some(9)), Ok(()));
    assert_eq!(
        dated(r#"{"exp":10}"#, Some(10)),
        Err(ClaimsExpectationErrors::Expired)
    );
}

/// RFC 7519 §4.1.5: the instant must be after or equal to `nbf`, so at `nbf` itself it is valid.
#[test]
fn at_its_nbf_a_token_is_valid() {
    assert_eq!(dated(r#"{"nbf":10}"#, Some(10)), Ok(()));
    assert_eq!(
        dated(r#"{"nbf":10}"#, Some(9)),
        Err(ClaimsExpectationErrors::NotYetValid)
    );
}

/// RFC 7519 §4.1.4, §4.1.5: the leeway moves `exp` later and `nbf` earlier by as much, and each
/// edge keeps its side: at `exp` and the leeway the token has expired, at `nbf` less it is valid.
#[test]
fn the_leeway_moves_exp_later_and_nbf_earlier() {
    assert_eq!(lenient(r#"{"exp":10}"#, 14, 5), Ok(()));
    assert_eq!(
        lenient(r#"{"exp":10}"#, 15, 5),
        Err(ClaimsExpectationErrors::Expired)
    );

    assert_eq!(lenient(r#"{"nbf":10}"#, 5, 5), Ok(()));
    assert_eq!(
        lenient(r#"{"nbf":10}"#, 4, 5),
        Err(ClaimsExpectationErrors::NotYetValid)
    );
}

/// With no instant given, the clock of the system judges `exp` and `nbf`: nobody has to ask.
#[test]
fn without_an_instant_the_clock_of_the_system_judges() {
    assert_eq!(
        dated(r#"{"exp":1}"#, None),
        Err(ClaimsExpectationErrors::Expired)
    );
    assert_eq!(
        dated(r#"{"nbf":253402300799}"#, None),
        Err(ClaimsExpectationErrors::NotYetValid)
    );
}
