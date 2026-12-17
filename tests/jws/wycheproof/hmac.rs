use serde_json::json;

use std::error::Error;

use serde_json::Value;

use super::support::list;

use super::support::text;

use super::support::case;

use super::support::count;

use super::support::unhex;

use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::jwa::Hs256;

use kauthnz_jose::jwa::Hs384;

use kauthnz_jose::jwa::Hs512;

use super::support::expected;

use super::support::base64url;

use kauthnz_jose::jws::Verifier;

use kauthnz_jose::jwk::JwkErrors;

use kauthnz_jose::jwk::FitErrors;

use kauthnz_jose::jws::VerifierErrors;

const SHA256: &str = include_str!("../../../testdata/wycheproof/hmac_sha256_test.json");

const SHA384: &str = include_str!("../../../testdata/wycheproof/hmac_sha384_test.json");

const SHA512: &str = include_str!("../../../testdata/wycheproof/hmac_sha512_test.json");

/// The key of `test` as its JWK (RFC 7518 §6.4), declaring the `alg` of its file, so that a secret
/// too short for it is refused when read.
fn source(test: &Value, alg: &str) -> Result<String, Box<dyn Error>> {
    Ok(json!({
        "kty": "oct",
        "alg": alg,
        "k": base64url(&unhex(text(test, "key")?)?),
    })
    .to_string())
}

/// What reading the keys of `group` gives for an HMAC of `bits`: a secret shorter than its hash,
/// valid for Wycheproof, is refused when read, since RFC 7518 §3.2 makes it as long or longer. As
/// one no algorithm takes when it is shorter than the 32 bytes of HS256, the shortest.
fn refused_key(group: &Value, bits: usize) -> Result<Option<JwkErrors>, Box<dyn Error>> {
    let size = count(group, "keySize")?;

    let refused = if size < 256 {
        FitErrors::NoAlgorithm
    } else if size < bits {
        FitErrors::AlgAndKey
    } else {
        return Ok(None);
    };

    Ok(Some(JwkErrors::Fit(refused)))
}

/// What verifying `test` of `group` gives for an HMAC of `bits`: a tag cut short, valid for
/// Wycheproof, is refused by its length, since the signature of RFC 7518 §3.2 is the whole HMAC.
fn expected_tag(
    group: &Value,
    test: &Value,
    bits: usize,
) -> Result<Result<(), VerifierErrors>, Box<dyn Error>> {
    if count(group, "tagSize")? < bits {
        Ok(Err(VerifierErrors::InvalidSignature))
    } else {
        expected(test)
    }
}

/// Keys shorter than the hash, as long, and longer, each with whole tags, tags cut in half, and
/// tags with a bit changed.
#[test]
fn hs256_verifies_only_what_wycheproof_finds_valid() -> Result<(), Box<dyn Error>> {
    let file: Value = serde_json::from_str(SHA256)?;

    let mut checked = 0;

    for group in list(&file, "testGroups")? {
        let refused = refused_key(group, 256)?;

        for test in list(group, "tests")? {
            let case = case(test)?;

            let read = match Jwk::read_secret(source(test, "HS256")?.as_bytes()) {
                Ok(jwk) => Ok(jwk.bind::<Hs256>()?),

                Err(error) => Err(error),
            };

            match (&read, &refused) {
                (Err(error), Some(refused)) => assert_eq!(error, refused, "{case}"),

                (Ok(jwk), None) => {
                    let message = unhex(text(test, "msg")?)?;

                    let tag = unhex(text(test, "tag")?)?;

                    assert_eq!(
                        jwk.key().verify(&message, &tag),
                        expected_tag(group, test, 256)?,
                        "{case}"
                    );
                }

                (Ok(_), Some(refused)) => {
                    return Err(format!("{case}: read, not {refused:?}").into());
                }

                (Err(error), None) => return Err(format!("{case}: refused with {error:?}").into()),
            }

            checked += 1;
        }
    }

    assert_eq!(checked, count(&file, "numberOfTests")?);

    Ok(())
}

/// As HS256, with SHA-384.
#[test]
fn hs384_verifies_only_what_wycheproof_finds_valid() -> Result<(), Box<dyn Error>> {
    let file: Value = serde_json::from_str(SHA384)?;

    let mut checked = 0;

    for group in list(&file, "testGroups")? {
        let refused = refused_key(group, 384)?;

        for test in list(group, "tests")? {
            let case = case(test)?;

            let read = match Jwk::read_secret(source(test, "HS384")?.as_bytes()) {
                Ok(jwk) => Ok(jwk.bind::<Hs384>()?),

                Err(error) => Err(error),
            };

            match (&read, &refused) {
                (Err(error), Some(refused)) => assert_eq!(error, refused, "{case}"),

                (Ok(jwk), None) => {
                    let message = unhex(text(test, "msg")?)?;

                    let tag = unhex(text(test, "tag")?)?;

                    assert_eq!(
                        jwk.key().verify(&message, &tag),
                        expected_tag(group, test, 384)?,
                        "{case}"
                    );
                }

                (Ok(_), Some(refused)) => {
                    return Err(format!("{case}: read, not {refused:?}").into());
                }

                (Err(error), None) => return Err(format!("{case}: refused with {error:?}").into()),
            }

            checked += 1;
        }
    }

    assert_eq!(checked, count(&file, "numberOfTests")?);

    Ok(())
}

/// As HS256, with SHA-512.
#[test]
fn hs512_verifies_only_what_wycheproof_finds_valid() -> Result<(), Box<dyn Error>> {
    let file: Value = serde_json::from_str(SHA512)?;

    let mut checked = 0;

    for group in list(&file, "testGroups")? {
        let refused = refused_key(group, 512)?;

        for test in list(group, "tests")? {
            let case = case(test)?;

            let read = match Jwk::read_secret(source(test, "HS512")?.as_bytes()) {
                Ok(jwk) => Ok(jwk.bind::<Hs512>()?),

                Err(error) => Err(error),
            };

            match (&read, &refused) {
                (Err(error), Some(refused)) => assert_eq!(error, refused, "{case}"),

                (Ok(jwk), None) => {
                    let message = unhex(text(test, "msg")?)?;

                    let tag = unhex(text(test, "tag")?)?;

                    assert_eq!(
                        jwk.key().verify(&message, &tag),
                        expected_tag(group, test, 512)?,
                        "{case}"
                    );
                }

                (Ok(_), Some(refused)) => {
                    return Err(format!("{case}: read, not {refused:?}").into());
                }

                (Err(error), None) => return Err(format!("{case}: refused with {error:?}").into()),
            }

            checked += 1;
        }
    }

    assert_eq!(checked, count(&file, "numberOfTests")?);

    Ok(())
}
