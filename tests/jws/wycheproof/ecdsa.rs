use serde_json::json;

use std::error::Error;

use serde_json::Value;

use super::support::list;

use super::support::text;

use super::support::case;

use super::support::count;

use super::support::unhex;

use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::jwa::Es256;

use kauthnz_jose::jwa::Es384;

use kauthnz_jose::jwa::Es512;

use super::support::expected;

use super::support::base64url;

use kauthnz_jose::jws::Verifier;

const P256: &str =
    include_str!("../../../testdata/wycheproof/ecdsa_secp256r1_sha256_p1363_test.json");

const P384: &str =
    include_str!("../../../testdata/wycheproof/ecdsa_secp384r1_sha384_p1363_test.json");

const P521: &str =
    include_str!("../../../testdata/wycheproof/ecdsa_secp521r1_sha512_p1363_test.json");

/// `hex` as a coordinate of `width` bytes, the full size RFC 7518 §6.2.1.2 asks of `x` and `y`:
/// Wycheproof writes it as a signed integer, with a zero in front when its first bit is set, or
/// shorter when it starts with zeros.
fn coordinate(hex: &str, width: usize) -> Result<Vec<u8>, Box<dyn Error>> {
    let value: Vec<u8> = unhex(hex)?
        .into_iter()
        .skip_while(|byte| *byte == 0)
        .collect();

    let padding = width
        .checked_sub(value.len())
        .ok_or_else(|| format!("coordinate {hex} wider than {width} bytes"))?;

    Ok([vec![0; padding], value].concat())
}

/// The key of `group` as its JWK on `curve` (RFC 7518 §6.2.1), written from its coordinates since
/// not every group has one.
fn source(group: &Value, curve: &str, width: usize) -> Result<String, Box<dyn Error>> {
    let public = group.get("publicKey").ok_or("no publicKey")?;

    Ok(json!({
        "kty": "EC",
        "crv": curve,
        "x": base64url(&coordinate(text(public, "wx")?, width)?),
        "y": base64url(&coordinate(text(public, "wy")?, width)?),
    })
    .to_string())
}

/// Among them: an `R` or `S` of zero, of the order or above it, signatures of the wrong size, the
/// special cases of the hash and of the arithmetic, and keys at the edges of the curve. A high `S`
/// verifies, as `n - S` does: RFC 7518 §3.4 asks nothing of `S` but its width.
#[test]
fn es256_verifies_only_what_wycheproof_finds_valid() -> Result<(), Box<dyn Error>> {
    let file: Value = serde_json::from_str(P256)?;

    let mut checked = 0;

    for group in list(&file, "testGroups")? {
        let jwk = Jwk::read_public(source(group, "P-256", 32)?.as_bytes())?.bind::<Es256>()?;

        for test in list(group, "tests")? {
            let case = case(test)?;

            let message = unhex(text(test, "msg")?)?;

            let signature = unhex(text(test, "sig")?)?;

            assert_eq!(
                jwk.key().verify(&message, &signature),
                expected(test)?,
                "{case}"
            );

            checked += 1;
        }
    }

    assert_eq!(checked, count(&file, "numberOfTests")?);

    Ok(())
}

/// As ES256, on P-384 and SHA-384.
#[test]
fn es384_verifies_only_what_wycheproof_finds_valid() -> Result<(), Box<dyn Error>> {
    let file: Value = serde_json::from_str(P384)?;

    let mut checked = 0;

    for group in list(&file, "testGroups")? {
        let jwk = Jwk::read_public(source(group, "P-384", 48)?.as_bytes())?.bind::<Es384>()?;

        for test in list(group, "tests")? {
            let case = case(test)?;

            let message = unhex(text(test, "msg")?)?;

            let signature = unhex(text(test, "sig")?)?;

            assert_eq!(
                jwk.key().verify(&message, &signature),
                expected(test)?,
                "{case}"
            );

            checked += 1;
        }
    }

    assert_eq!(checked, count(&file, "numberOfTests")?);

    Ok(())
}

/// As ES256, on P-521 and SHA-512: each coordinate and each half of the signature is 66 bytes, its
/// zeros at the start kept.
#[test]
fn es512_verifies_only_what_wycheproof_finds_valid() -> Result<(), Box<dyn Error>> {
    let file: Value = serde_json::from_str(P521)?;

    let mut checked = 0;

    for group in list(&file, "testGroups")? {
        let jwk = Jwk::read_public(source(group, "P-521", 66)?.as_bytes())?.bind::<Es512>()?;

        for test in list(group, "tests")? {
            let case = case(test)?;

            let message = unhex(text(test, "msg")?)?;

            let signature = unhex(text(test, "sig")?)?;

            assert_eq!(
                jwk.key().verify(&message, &signature),
                expected(test)?,
                "{case}"
            );

            checked += 1;
        }
    }

    assert_eq!(checked, count(&file, "numberOfTests")?);

    Ok(())
}
