//! A tenant's access token, from the key that signs it to the resource server that verifies it,
//! through the public API only: the alg from the tenant's configuration, on both sides and never
//! from the header; the key out of the tenant's set by the `kid` of the token, which only chooses.

use std::error::Error;

use std::time::Duration;

use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::jwt::Jwt;

use kauthnz_jose::key::Secret;

use kauthnz_jose::jws::Signer;

use kauthnz_jose::jwk::JwkSet;

use kauthnz_jose::jwt::Issuer;

use kauthnz_jose::key::Private;

use kauthnz_jose::jws::Verifier;

use kauthnz_jose::jwt::Audience;

use kauthnz_jose::jws::TokenType;

use kauthnz_jose::key::RsaModulus;

use kauthnz_jose::jwt::VerifiedJwt;

use kauthnz_jose::jwk::AnyBoundPrivate;

use kauthnz_jose::jwa::SigningAlgorithm;

const ISSUER: &str = "https://as.example/tenants/acme";

const AUDIENCE: &str = "https://rs.example";

const SCOPE: &str = "read write";

/// RFC 9068 §2.1.
struct AccessToken;

impl TokenType for AccessToken {
    const TYP: &'static str = "at+jwt";
}

/// The authorization server signs an access token of the tenant with `signer`, the `kid` of its
/// key in the header.
fn issued<S>(signer: &S, kid: &str) -> Result<String, Box<dyn Error>>
where
    S: Signer,
{
    Ok(Jwt::signer()
        .headers()
        .kid(kid)
        .typ::<AccessToken>()
        .claims()
        .issuer(Issuer::new(ISSUER)?)
        .audience(Audience::single(AUDIENCE)?)
        .expires_in(Duration::from_secs(3600))?
        .extra("scope", SCOPE)?
        .sign(signer)?)
}

/// The resource server verifies `token` as an access token of the tenant, with the key `find`
/// takes out of the tenant's keys by the `kid` of its header, not authenticated yet.
fn verified<F, V>(token: &str, find: F) -> Result<VerifiedJwt, Box<dyn Error>>
where
    F: FnOnce(Option<&str>) -> Result<V, Box<dyn Error>>,
    V: Verifier,
{
    let headers = Jwt::verifier(token)?
        .claims()
        .issuer(Issuer::new(ISSUER)?)
        .audience(Audience::single(AUDIENCE)?)
        .headers();

    let verifier = find(headers.kid())?;

    Ok(headers.typ::<AccessToken>()?.verify(&verifier)?)
}

/// What the resource server reads is what the authorization server signed: under the alg of the
/// tenant, by the key of `kid`, with its scope.
fn assert_read_as_issued(jwt: &VerifiedJwt, alg: SigningAlgorithm, kid: &str) {
    assert_eq!(jwt.header().alg(), alg);

    assert_eq!(jwt.header().kid(), Some(kid));

    assert_eq!(jwt.claims().extra()["scope"], SCOPE);
}

/// The tenant's current key and its next one, both of `alg`, published in its JWK Set; the current
/// one stored, read back to sign, and found again in the published set by who verifies.
fn issued_and_verified_with(
    alg: SigningAlgorithm,
    [current, next]: [AnyBoundPrivate; 2],
) -> Result<(), Box<dyn Error>> {
    let kid = current.kid().ok_or("a generated key has a kid")?.to_owned();

    let published = JwkSet::publish(&[current.public(), next.public()])?;

    let stored = current.into_private_json()?;

    let signer = Jwk::read_private(stored.as_bytes())?.bind_expected(alg)?;

    let token = issued(&signer, &kid)?;

    let set = JwkSet::read_public(published.as_bytes())?;

    let jwt = verified(&token, |kid| Ok(set.get(kid)?.bind_expected(alg)?))?;

    assert_read_as_issued(&jwt, alg, &kid);

    Ok(())
}

#[test]
fn an_access_token_goes_from_the_tenants_key_to_the_resource_server_under_each_asymmetric_alg()
-> Result<(), Box<dyn Error>> {
    for alg in [
        SigningAlgorithm::Es256,
        SigningAlgorithm::Es384,
        SigningAlgorithm::Es512,
        SigningAlgorithm::Ed25519,
    ] {
        let keys = [
            Jwk::<Private>::generate_expected(alg)?,
            Jwk::<Private>::generate_expected(alg)?,
        ];

        issued_and_verified_with(alg, keys)?;
    }

    let alg = SigningAlgorithm::Ps256;

    let keys = [
        Jwk::<Private>::generate_rsa_expected(alg, RsaModulus::Bits2048)?,
        Jwk::<Private>::generate_rsa_expected(alg, RsaModulus::Bits2048)?,
    ];

    issued_and_verified_with(alg, keys)
}

/// A secret is never published: the authorization server and the resource server share the
/// tenant's set of secrets from their configuration, the current one and the next one.
#[test]
fn an_access_token_goes_from_the_tenants_shared_secret_to_the_resource_server_under_each_hmac_alg()
-> Result<(), Box<dyn Error>> {
    for alg in [
        SigningAlgorithm::Hs256,
        SigningAlgorithm::Hs384,
        SigningAlgorithm::Hs512,
    ] {
        let current = Jwk::<Secret>::generate_expected(alg)?;

        let kid = current
            .kid()
            .ok_or("a generated secret has a kid")?
            .to_owned();

        let current = current.into_private_json()?;

        let next = Jwk::<Secret>::generate_expected(alg)?.into_private_json()?;

        let shared = format!(r#"{{"keys":[{},{}]}}"#, current.as_str(), next.as_str());

        let signer = Jwk::read_secret(current.as_bytes())?.bind_expected(alg)?;

        let token = issued(&signer, &kid)?;

        let set = JwkSet::read_secret(shared.as_bytes())?;

        let jwt = verified(&token, |kid| Ok(set.get(kid)?.bind_expected(alg)?))?;

        assert_read_as_issued(&jwt, alg, &kid);
    }

    Ok(())
}
