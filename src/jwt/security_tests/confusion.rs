use crate::jws::Jws;

use crate::jwk::Jwk;

use crate::jwt::Jwt;

use crate::key::Key;

use crate::jwa::Hs256;

use serde::Deserialize;

use crate::key::Secret;

use crate::jwt::Issuer;

use super::support::key;

use crate::key::Private;

use crate::jwt::Audience;

use crate::jws::TokenType;

use crate::jwk::AnyBoundPublic;

use crate::jwa::SigningAlgorithm;

use crate::jws::VerificationErrors;

use crate::jwt::JwtVerificationErrors;

use crate::jws::HeaderRequirementErrors;

const ISSUER: &str = "https://as.example";

const AUDIENCE: &str = "https://rs.example";

/// RFC 9068 §2.1.
struct AccessToken;

impl TokenType for AccessToken {
    const TYP: &'static str = "at+jwt";
}

/// What RFC 7519 §5.1 recommends for a JWT, and what an ID token often carries.
struct IdToken;

impl TokenType for IdToken {
    const TYP: &'static str = "JWT";
}

/// The claims an access token must have to be read as one: none of them in the forged token.
#[derive(Deserialize)]
struct Scoped {
    #[expect(dead_code, reason = "only whether it can be read matters")]
    scope: String,
}

/// McLean 2015 and CVE-2015-9235 through a JWT: HS256 keyed by the public JWK the issuer publishes.
/// Its claims would be refused as well, for another audience and expired, and they don't fit the
/// type asked for: the alg refuses it first, so no claim of a forged token is judged or read into
/// your type (RFC 8725 §3.1), with the key typed or bound at run time.
#[test]
fn a_confused_alg_refuses_the_token_before_its_claims_are_judged() {
    let signer = Jwk::<Private>::generate_expected(SigningAlgorithm::Es256).unwrap();

    let bound = signer.public();

    let AnyBoundPublic::Es256(typed) = &bound else {
        panic!("generated for ES256");
    };

    let secret = Key::<Secret<Hs256>>::from_bytes(signer.to_public_json().as_bytes()).unwrap();

    let forged = Jws::signer()
        .compact()
        .payload(r#"{"iss":"https://as.example","aud":"https://other.example","exp":1}"#)
        .sign(&secret)
        .unwrap();

    let headers = || {
        Jwt::verifier(&forged)
            .unwrap()
            .claims()
            .issuer(Issuer::new(ISSUER).unwrap())
            .audience(Audience::single(AUDIENCE).unwrap())
            .headers()
    };

    let confused = Some(JwtVerificationErrors::Token(
        VerificationErrors::AlgMismatch,
    ));

    assert_eq!(headers().verify(typed.key()).err(), confused);

    assert_eq!(headers().verify(&bound).err(), confused);

    assert_eq!(headers().verify_as::<Scoped>(typed.key()).err(), confused);

    assert_eq!(headers().verify_as::<Scoped>(&bound).err(), confused);
}

/// RFC 8725 §2.8 and §3.11: an ID token of the same issuer, for the same audience, signed by the
/// same key, presented where an access token is required. Only the `typ` tells them apart (RFC 9068
/// §2.1): `JWT`, or none at all, is refused where `at+jwt` is required.
#[test]
fn an_id_token_is_not_taken_for_an_access_token() {
    let key = key();

    let issuer = || Issuer::new(ISSUER).unwrap();

    let audience = || Audience::single(AUDIENCE).unwrap();

    let typed_as_jwt = Jwt::signer()
        .headers()
        .typ::<IdToken>()
        .claims()
        .issuer(issuer())
        .audience(audience())
        .sign(&key)
        .unwrap();

    let untyped = Jwt::signer()
        .claims()
        .issuer(issuer())
        .audience(audience())
        .sign(&key)
        .unwrap();

    let access_token = Jwt::signer()
        .headers()
        .typ::<AccessToken>()
        .claims()
        .issuer(issuer())
        .audience(audience())
        .sign(&key)
        .unwrap();

    let required = |token: &str| {
        Jwt::verifier(token)
            .unwrap()
            .claims()
            .issuer(issuer())
            .audience(audience())
            .headers()
            .typ::<AccessToken>()
            .err()
    };

    assert_eq!(
        required(&typed_as_jwt),
        Some(HeaderRequirementErrors::TypMismatch)
    );

    assert_eq!(
        required(&untyped),
        Some(HeaderRequirementErrors::TypMissing)
    );

    assert_eq!(required(&access_token), None);
}
