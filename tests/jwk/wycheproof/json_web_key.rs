use std::error::Error;

use serde_json::Value;

use kauthnz_jose::jws::Jws;

use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::key::Public;

use kauthnz_jose::key::Secret;

use kauthnz_jose::jwk::JwkSet;

use kauthnz_jose::jwk::EcErrors;

use kauthnz_jose::jws::Verifier;

use kauthnz_jose::jwk::AlgErrors;

use kauthnz_jose::jwk::FitErrors;

use kauthnz_jose::jwk::JwkErrors;

use kauthnz_jose::jwk::OctKeyErrors;

use kauthnz_jose::jwk::JwkSetErrors;

use kauthnz_jose::jwk::RsaKeyErrors;

use kauthnz_jose::jws::HeaderBuilder;

use kauthnz_jose::jwk::EcCurveErrors;

use kauthnz_jose::jwk::AnyBoundPublic;

use kauthnz_jose::jwk::AnyBoundSecret;

use kauthnz_jose::jwk::CoherenceErrors;

use kauthnz_jose::jwk::KeyMetadataErrors;

use kauthnz_jose::jws::UnverifiedCompact;

use kauthnz_jose::jwk::ClassificationErrors;

const VECTORS: &str = include_str!("../../../testdata/wycheproof/json_web_key_test.json");

/// The keys of a group, read as this crate takes them.
enum Keys {
    /// A published JWK Set (RFC 7517 §5), as from a `jwks_uri`.
    Published(JwkSet<Public>),

    /// A secret alone, as whoever shares it holds it.
    Secret(Jwk<Secret>),

    /// A set of secrets (RFC 7517 Appendix A.3), as from a configuration.
    Secrets(JwkSet<Secret>),
}

/// Why the keys of a group are refused when read.
#[derive(Debug, PartialEq)]
enum Refused {
    /// The set, whole.
    Set(JwkSetErrors),

    /// Its key: the secret, or the one key of the set, left out of it.
    Key(JwkErrors),
}

/// Invalid for Wycheproof, opened here: tcId 4 repeats a `kid` on a second secret whose `k` is not
/// canonical base64url, its last character with pad bits that are not zero (RFC 4648 §3.5). It is
/// left out as no key of the set, and the one key left, with that `kid`, signed the token.
const OPENED: [usize; 1] = [4];

/// Why the keys of the test `id` are refused, when they are: all of them `invalid` for
/// Wycheproof.
fn refused(id: usize) -> Option<Refused> {
    let key = match id {
        // A set of secrets with an EC public key in it.
        1 => return Some(Refused::Set(JwkSetErrors::NotASecret { index: 1 })),

        // RSA1_5 and A256GCM, which this crate does not implement, and ES521 and ES224, which no
        // registry has.
        6 | 19 | 20 | 25 => JwkErrors::Metadata(KeyMetadataErrors::Alg(AlgErrors::Unsupported)),

        7 => JwkErrors::Classification(ClassificationErrors::RsaKey(RsaKeyErrors::RocaFingerprint)),

        8 => JwkErrors::Classification(ClassificationErrors::RsaKey(RsaKeyErrors::TooShort)),

        9 => JwkErrors::Classification(ClassificationErrors::RsaKey(
            RsaKeyErrors::UnsupportedExponent,
        )),

        // An HMAC secret shorter than its hash (RFC 7518 §3.2): of 31 bytes no algorithm takes
        // it, of 47 and 63 not the one it declares.
        10 => JwkErrors::Fit(FitErrors::NoAlgorithm),

        11 | 12 => JwkErrors::Fit(FitErrors::AlgAndKey),

        16..=18 => JwkErrors::Classification(ClassificationErrors::OctKey(OctKeyErrors::Empty)),

        // `use: enc` with ES256, and `use: sig` with A256KW.
        21 | 26 => JwkErrors::Metadata(KeyMetadataErrors::Coherence(CoherenceErrors::UseAndAlg)),

        22 => JwkErrors::Classification(ClassificationErrors::EcCurve(EcCurveErrors::NotOnCurve)),

        // P-384 with the coordinates of a P-256 key.
        23 => JwkErrors::Classification(ClassificationErrors::Ec(EcErrors::InvalidLength("x"))),

        // `kty: RSA` with the members of an EC key.
        24 => JwkErrors::Classification(ClassificationErrors::MissingMember("n")),

        _ => return None,
    };

    Some(Refused::Key(key))
}

/// `set` read as a published JWK Set, its key left out refused as the key.
fn published(set: &Value) -> Result<Keys, Refused> {
    match JwkSet::read_public(set.to_string().as_bytes()) {
        Ok(set) => Ok(Keys::Published(set)),

        Err(JwkSetErrors::NoUsableKey(discarded)) => Err(Refused::Key(discarded.error())),

        Err(error) => Err(Refused::Set(error)),
    }
}

/// The keys of `group`: its public set when it has one, its secret when it has one alone, and
/// otherwise its set of secrets.
fn read(group: &Value) -> Result<Result<Keys, Refused>, Box<dyn Error>> {
    if let Some(public) = group.get("public") {
        return Ok(published(public));
    }

    let private = group.get("private").ok_or("no keys")?;

    let keys = private
        .get("keys")
        .and_then(Value::as_array)
        .ok_or("no keys")?;

    Ok(match keys.as_slice() {
        [secret] => Jwk::read_secret(secret.to_string().as_bytes())
            .map(Keys::Secret)
            .map_err(Refused::Key),

        _ => secrets(private),
    })
}

/// `set` read as a set of secrets, its key left out refused as the key.
fn secrets(set: &Value) -> Result<Keys, Refused> {
    match JwkSet::read_secret(set.to_string().as_bytes()) {
        Ok(set) => Ok(Keys::Secrets(set)),

        Err(JwkSetErrors::NoUsableKey(discarded)) => Err(Refused::Key(discarded.error())),

        Err(error) => Err(Refused::Set(error)),
    }
}

fn verified<V>(headers: HeaderBuilder<UnverifiedCompact<'_>>, key: &V) -> Result<(), Box<dyn Error>>
where
    V: Verifier,
{
    headers.verify(key)?;

    Ok(())
}

/// What opening `token` with `keys` gives: from a set, the key of its `kid`; bound to the `alg`
/// it declares, then the JWS verified.
fn opened(keys: Keys, token: &str) -> Result<(), Box<dyn Error>> {
    let headers = Jws::verifier(token).compact()?.headers();

    match keys {
        Keys::Published(set) => match set.get(headers.kid())?.bind_declared()? {
            AnyBoundPublic::Es256(jwk) => verified(headers, jwk.key()),

            AnyBoundPublic::Es384(jwk) => verified(headers, jwk.key()),

            AnyBoundPublic::Es512(jwk) => verified(headers, jwk.key()),

            AnyBoundPublic::Rs256(jwk) => verified(headers, jwk.key()),

            AnyBoundPublic::Rs384(jwk) => verified(headers, jwk.key()),

            AnyBoundPublic::Rs512(jwk) => verified(headers, jwk.key()),

            AnyBoundPublic::Ps256(jwk) => verified(headers, jwk.key()),

            AnyBoundPublic::Ps384(jwk) => verified(headers, jwk.key()),

            AnyBoundPublic::Ps512(jwk) => verified(headers, jwk.key()),

            AnyBoundPublic::Ed25519(jwk) => verified(headers, jwk.key()),

            #[cfg(feature = "ml-dsa")]
            AnyBoundPublic::MlDsa44(jwk) => verified(headers, jwk.key()),

            #[cfg(feature = "ml-dsa")]
            AnyBoundPublic::MlDsa65(jwk) => verified(headers, jwk.key()),

            #[cfg(feature = "ml-dsa")]
            AnyBoundPublic::MlDsa87(jwk) => verified(headers, jwk.key()),
        },

        Keys::Secret(jwk) => secret(jwk, headers),

        Keys::Secrets(set) => secret(set.get(headers.kid())?, headers),
    }
}

/// The secret bound to the `alg` it declares, then the JWS verified.
fn secret(
    jwk: Jwk<Secret>,
    headers: HeaderBuilder<UnverifiedCompact<'_>>,
) -> Result<(), Box<dyn Error>> {
    match jwk.bind_declared()? {
        AnyBoundSecret::Hs256(jwk) => verified(headers, jwk.key()),

        AnyBoundSecret::Hs384(jwk) => verified(headers, jwk.key()),

        AnyBoundSecret::Hs512(jwk) => verified(headers, jwk.key()),
    }
}

/// Keys that no verifier should take, each refused when read with its reason: ROCA, RSA of 1024
/// bits or of `e = 1`, HMAC secrets short or empty, a point off its curve, `alg`, `use` and
/// `crv` that disagree, and a set of secrets with a public key. The keys that are taken verify
/// their token.
#[test]
fn a_key_is_taken_only_as_wycheproof_finds_it() -> Result<(), Box<dyn Error>> {
    let file: Value = serde_json::from_str(VECTORS)?;

    let groups = file
        .get("testGroups")
        .and_then(Value::as_array)
        .ok_or("no testGroups")?;

    let mut checked = 0;

    for group in groups {
        let tests = group
            .get("tests")
            .and_then(Value::as_array)
            .ok_or("no tests")?;

        for test in tests {
            let id = test.get("tcId").and_then(Value::as_u64).ok_or("no tcId")?;

            let id = usize::try_from(id)?;

            let token = test.get("jws").and_then(Value::as_str).ok_or("no jws")?;

            let valid = match test.get("result").and_then(Value::as_str) {
                Some("valid") => true,

                Some("invalid" | "acceptable") => false,

                other => return Err(format!("tcId {id}: result {other:?}").into()),
            };

            match (read(group)?, refused(id)) {
                (Err(refused), Some(expected)) => assert_eq!(refused, expected, "tcId {id}"),

                (Ok(keys), None) => {
                    let opened = opened(keys, token);

                    assert_eq!(
                        opened.is_ok(),
                        valid || OPENED.contains(&id),
                        "tcId {id}: {opened:?}"
                    );
                }

                (Ok(_), Some(expected)) => {
                    return Err(format!("tcId {id}: read, not {expected:?}").into());
                }

                (Err(refused), None) => {
                    return Err(format!("tcId {id}: refused with {refused:?}").into());
                }
            }

            checked += 1;
        }
    }

    let declared = file
        .get("numberOfTests")
        .and_then(Value::as_u64)
        .ok_or("no numberOfTests")?;

    assert_eq!(u64::try_from(checked)?, declared);

    Ok(())
}
