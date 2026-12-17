use serde_json::json;

use std::error::Error;

use serde_json::Value;

use super::support::list;

use super::support::text;

use super::support::case;

use super::support::count;

use super::support::unhex;

use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::jwa::Ed25519;

use super::support::flagged;

use super::support::expected;

use super::support::base64url;

use kauthnz_jose::jws::Verifier;

use kauthnz_jose::jwk::JwkErrors;

use kauthnz_jose::jwk::Ed25519Errors;

use kauthnz_jose::jwk::ClassificationErrors;

const VECTORS: &str = include_str!("../../../testdata/wycheproof/ed25519_test.json");

/// What reading the key of `test` gives when Wycheproof flags it: a point of small or mixed order,
/// which no real signer has (RFC 8032 §5.1.5 makes `A = [s]B`, in the subgroup of `B`).
fn refused_key(test: &Value) -> Result<Option<JwkErrors>, Box<dyn Error>> {
    let order = if flagged(test, "SmallOrderPublicKey")? {
        Ed25519Errors::SmallOrder
    } else if flagged(test, "MixedOrderPublicKey")? {
        Ed25519Errors::MixedOrder
    } else {
        return Ok(None);
    };

    Ok(Some(JwkErrors::Classification(
        ClassificationErrors::Ed25519(order),
    )))
}

/// Among them: an `S` not reduced, an `R` not canonical or of small order, signatures with garbage,
/// truncated or compressed, and the TinkOverflow cases. The key of each group enters as its JWK
/// (RFC 8037 §2), written from its bytes since not every group has one.
#[test]
fn ed25519_verifies_only_what_wycheproof_finds_valid() -> Result<(), Box<dyn Error>> {
    let file: Value = serde_json::from_str(VECTORS)?;

    let mut checked = 0;

    for group in list(&file, "testGroups")? {
        let public = group.get("publicKey").ok_or("no publicKey")?;

        let source = json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": base64url(&unhex(text(public, "pk")?)?),
        })
        .to_string();

        let read = match Jwk::read_public(source.as_bytes()) {
            Ok(jwk) => Ok(jwk.bind::<Ed25519>()?),

            Err(error) => Err(error),
        };

        for test in list(group, "tests")? {
            let case = case(test)?;

            match (&read, refused_key(test)?) {
                (Err(error), Some(refused)) => assert_eq!(error, &refused, "{case}"),

                (Ok(jwk), None) => {
                    let message = unhex(text(test, "msg")?)?;

                    let signature = unhex(text(test, "sig")?)?;

                    assert_eq!(
                        jwk.key().verify(&message, &signature),
                        expected(test)?,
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
