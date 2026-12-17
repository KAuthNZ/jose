use std::error::Error;

use serde_json::Value;

use super::support::list;

use super::support::text;

use super::support::case;

use super::support::count;

use kauthnz_jose::jws::Jws;

use kauthnz_jose::jwk::Jwk;

use super::support::expected;

use kauthnz_jose::jws::Verifier;

use kauthnz_jose::jwk::AnyBoundPublic;

use kauthnz_jose::jwk::AnyBoundSecret;

const VECTORS: &str = include_str!("../../../testdata/wycheproof/json_web_signature_test.json");

/// Valid for Wycheproof, refused here.
const REFUSED: [(usize, &str); 6] = [
    (
        346,
        "Figure 20 of RFC 7520 is PS384 and its JWK declares PS256: the alg of the token is not \
         the one of the key (RFC 8725 §3.1)",
    ),
    (
        347,
        "its JWK declares ES521, an alg no registry has: refused when read",
    ),
    (350, "as 346, with key_ops"),
    (351, "as 347, with key_ops"),
    (
        372,
        "a `?` inside the header, which base64url does not have (RFC 7515 §2)",
    ),
    (373, "as 372, inside the payload"),
];

/// Invalid for Wycheproof, opened here: neither has the padding it is named for, each is the token
/// of tcId 357, valid.
const OPENED: [usize; 2] = [367, 370];

/// Verifies `token` with `key`, as its form asks: `header..signature` is the form of a detached
/// payload (RFC 7515 Appendix F), here the empty one, given as whoever expects it would.
fn verified<V>(token: &str, key: &V) -> Result<(), Box<dyn Error>>
where
    V: Verifier,
{
    if token.split('.').nth(1) == Some("") {
        Jws::verifier(token)
            .compact_detached()?
            .payload(b"")
            .verify(key)?;
    } else {
        Jws::verifier(token).compact()?.verify(key)?;
    }

    Ok(())
}

/// What opening `token` with the key of `group` gives: its public JWK, or its secret one when it
/// has no public side, read and bound to the `alg` it declares, then the JWS verified.
fn opened(group: &Value, token: &str) -> Result<(), Box<dyn Error>> {
    let Some(public) = group.get("public") else {
        let secret = group.get("private").ok_or("no private")?;

        return match Jwk::read_secret(secret.to_string().as_bytes())?.bind_declared()? {
            AnyBoundSecret::Hs256(jwk) => verified(token, jwk.key()),

            AnyBoundSecret::Hs384(jwk) => verified(token, jwk.key()),

            AnyBoundSecret::Hs512(jwk) => verified(token, jwk.key()),
        };
    };

    match Jwk::read_public(public.to_string().as_bytes())?.bind_declared()? {
        AnyBoundPublic::Es256(jwk) => verified(token, jwk.key()),

        AnyBoundPublic::Es384(jwk) => verified(token, jwk.key()),

        AnyBoundPublic::Es512(jwk) => verified(token, jwk.key()),

        AnyBoundPublic::Rs256(jwk) => verified(token, jwk.key()),

        AnyBoundPublic::Rs384(jwk) => verified(token, jwk.key()),

        AnyBoundPublic::Rs512(jwk) => verified(token, jwk.key()),

        AnyBoundPublic::Ps256(jwk) => verified(token, jwk.key()),

        AnyBoundPublic::Ps384(jwk) => verified(token, jwk.key()),

        AnyBoundPublic::Ps512(jwk) => verified(token, jwk.key()),

        AnyBoundPublic::Ed25519(jwk) => verified(token, jwk.key()),

        #[cfg(feature = "ml-dsa")]
        AnyBoundPublic::MlDsa44(jwk) => verified(token, jwk.key()),

        #[cfg(feature = "ml-dsa")]
        AnyBoundPublic::MlDsa65(jwk) => verified(token, jwk.key()),

        #[cfg(feature = "ml-dsa")]
        AnyBoundPublic::MlDsa87(jwk) => verified(token, jwk.key()),
    }
}

/// Whether `test` opens here: as Wycheproof says, but where they part.
fn opens(test: &Value) -> Result<bool, Box<dyn Error>> {
    let id = count(test, "tcId")?;

    if REFUSED.iter().any(|(refused, _)| *refused == id) {
        Ok(false)
    } else if OPENED.contains(&id) {
        Ok(true)
    } else {
        Ok(expected(test)?.is_ok())
    }
}

/// Whole tokens, each with the key of its group as a JWK: segments missing, added or changed,
/// `alg: none`, an HMAC key made of the public one, a `jwk` in the header, an `alg` of another
/// family, keys for encryption, the figures of RFC 7520, base64url written wrong, and the
/// signatures of PKCS #1, PSS and ECDSA bent every way.
#[test]
fn a_compact_jws_opens_only_as_wycheproof_finds_it() -> Result<(), Box<dyn Error>> {
    let file: Value = serde_json::from_str(VECTORS)?;

    let mut checked = 0;

    for group in list(&file, "testGroups")? {
        for test in list(group, "tests")? {
            let case = case(test)?;

            let opened = opened(group, text(test, "jws")?);

            assert_eq!(opened.is_ok(), opens(test)?, "{case}: {opened:?}");

            checked += 1;
        }
    }

    assert_eq!(checked, count(&file, "numberOfTests")?);

    Ok(())
}
