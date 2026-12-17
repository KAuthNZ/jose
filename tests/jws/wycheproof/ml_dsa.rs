use serde_json::json;

use std::error::Error;

use serde_json::Value;

use super::support::list;

use super::support::text;

use super::support::case;

use super::support::count;

use super::support::unhex;

use kauthnz_jose::jwk::Jwk;

use super::support::expected;

use super::support::base64url;

use kauthnz_jose::jwa::MlDsa44;

use kauthnz_jose::jwa::MlDsa65;

use kauthnz_jose::jwa::MlDsa87;

use kauthnz_jose::jws::Verifier;

use kauthnz_jose::jwk::JwkErrors;

use kauthnz_jose::jwk::FitErrors;

use kauthnz_jose::jws::VerifierErrors;

const ML_DSA_44: &str = include_str!("../../../testdata/wycheproof/mldsa_44_verify_test.json");

const ML_DSA_65: &str = include_str!("../../../testdata/wycheproof/mldsa_65_verify_test.json");

const ML_DSA_87: &str = include_str!("../../../testdata/wycheproof/mldsa_87_verify_test.json");

/// The key of `group` as its AKP JWK (RFC 9964 §4), under the `alg` an AKP key has to declare.
fn source(group: &Value, alg: &str) -> Result<String, Box<dyn Error>> {
    Ok(json!({
        "kty": "AKP",
        "alg": alg,
        "pub": base64url(&unhex(text(group, "publicKey")?)?),
    })
    .to_string())
}

/// What reading the key of `group` gives when its public key is not `bytes` long, the one length
/// its algorithm gives them (RFC 9964 §5): a key no algorithm takes.
fn refused_key(group: &Value, bytes: usize) -> Result<Option<JwkErrors>, Box<dyn Error>> {
    if unhex(text(group, "publicKey")?)?.len() == bytes {
        Ok(None)
    } else {
        Ok(Some(JwkErrors::Fit(FitErrors::NoAlgorithm)))
    }
}

/// What verifying `test` gives: one signed under a context, valid for Wycheproof, is refused,
/// since RFC 9964 §5 verifies under the empty one and lets no other be given.
fn expected_context(test: &Value) -> Result<Result<(), VerifierErrors>, Box<dyn Error>> {
    if test.get("ctx").is_none() || text(test, "ctx")?.is_empty() {
        expected(test)
    } else {
        Ok(Err(VerifierErrors::InvalidSignature))
    }
}

/// Among them: a `z` beyond its bound, hints written another way, signatures of another length,
/// keys of zeros or of another length, and the boundary cases of the arithmetic.
#[test]
fn ml_dsa_44_verifies_only_what_wycheproof_finds_valid() -> Result<(), Box<dyn Error>> {
    let file: Value = serde_json::from_str(ML_DSA_44)?;

    let mut checked = 0;

    for group in list(&file, "testGroups")? {
        let read = match Jwk::read_public(source(group, "ML-DSA-44")?.as_bytes()) {
            Ok(jwk) => Ok(jwk.bind::<MlDsa44>()?),

            Err(error) => Err(error),
        };

        let refused = refused_key(group, 1312)?;

        for test in list(group, "tests")? {
            let case = case(test)?;

            match (&read, &refused) {
                (Err(error), Some(refused)) => assert_eq!(error, refused, "{case}"),

                (Ok(jwk), None) => {
                    let message = unhex(text(test, "msg")?)?;

                    let signature = unhex(text(test, "sig")?)?;

                    assert_eq!(
                        jwk.key().verify(&message, &signature),
                        expected_context(test)?,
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

/// As ML-DSA-44, with the keys and signatures of ML-DSA-65.
#[test]
fn ml_dsa_65_verifies_only_what_wycheproof_finds_valid() -> Result<(), Box<dyn Error>> {
    let file: Value = serde_json::from_str(ML_DSA_65)?;

    let mut checked = 0;

    for group in list(&file, "testGroups")? {
        let read = match Jwk::read_public(source(group, "ML-DSA-65")?.as_bytes()) {
            Ok(jwk) => Ok(jwk.bind::<MlDsa65>()?),

            Err(error) => Err(error),
        };

        let refused = refused_key(group, 1952)?;

        for test in list(group, "tests")? {
            let case = case(test)?;

            match (&read, &refused) {
                (Err(error), Some(refused)) => assert_eq!(error, refused, "{case}"),

                (Ok(jwk), None) => {
                    let message = unhex(text(test, "msg")?)?;

                    let signature = unhex(text(test, "sig")?)?;

                    assert_eq!(
                        jwk.key().verify(&message, &signature),
                        expected_context(test)?,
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

/// As ML-DSA-44, with the keys and signatures of ML-DSA-87.
#[test]
fn ml_dsa_87_verifies_only_what_wycheproof_finds_valid() -> Result<(), Box<dyn Error>> {
    let file: Value = serde_json::from_str(ML_DSA_87)?;

    let mut checked = 0;

    for group in list(&file, "testGroups")? {
        let read = match Jwk::read_public(source(group, "ML-DSA-87")?.as_bytes()) {
            Ok(jwk) => Ok(jwk.bind::<MlDsa87>()?),

            Err(error) => Err(error),
        };

        let refused = refused_key(group, 2592)?;

        for test in list(group, "tests")? {
            let case = case(test)?;

            match (&read, &refused) {
                (Err(error), Some(refused)) => assert_eq!(error, refused, "{case}"),

                (Ok(jwk), None) => {
                    let message = unhex(text(test, "msg")?)?;

                    let signature = unhex(text(test, "sig")?)?;

                    assert_eq!(
                        jwk.key().verify(&message, &signature),
                        expected_context(test)?,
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
