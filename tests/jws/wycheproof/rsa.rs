use serde_json::json;

use std::error::Error;

use serde_json::Value;

use super::support::list;

use super::support::text;

use super::support::case;

use super::support::count;

use super::support::unhex;

use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::jwa::Rs256;

use kauthnz_jose::jwa::Rs384;

use kauthnz_jose::jwa::Rs512;

use kauthnz_jose::jwa::Ps256;

use kauthnz_jose::jwa::Ps384;

use kauthnz_jose::jwa::Ps512;

use super::support::expected;

use super::support::base64url;

use kauthnz_jose::jws::Verifier;

use kauthnz_jose::jwk::JwkErrors;

use kauthnz_jose::jwk::RsaKeyErrors;

use kauthnz_jose::jws::VerifierErrors;

use kauthnz_jose::jwk::ClassificationErrors;

const PKCS1_2048_SHA256: &str =
    include_str!("../../../testdata/wycheproof/rsa_signature_2048_sha256_test.json");

const PKCS1_4096_SHA256: &str =
    include_str!("../../../testdata/wycheproof/rsa_signature_4096_sha256_test.json");

const PKCS1_2048_SHA384: &str =
    include_str!("../../../testdata/wycheproof/rsa_signature_2048_sha384_test.json");

const PKCS1_4096_SHA384: &str =
    include_str!("../../../testdata/wycheproof/rsa_signature_4096_sha384_test.json");

const PKCS1_2048_SHA512: &str =
    include_str!("../../../testdata/wycheproof/rsa_signature_2048_sha512_test.json");

const PKCS1_4096_SHA512: &str =
    include_str!("../../../testdata/wycheproof/rsa_signature_4096_sha512_test.json");

const PSS_2048_SHA256_SALT_32: &str =
    include_str!("../../../testdata/wycheproof/rsa_pss_2048_sha256_mgf1_32_test.json");

const PSS_2048_SHA384_SALT_48: &str =
    include_str!("../../../testdata/wycheproof/rsa_pss_2048_sha384_mgf1_48_test.json");

const PSS_4096_SHA384_SALT_48: &str =
    include_str!("../../../testdata/wycheproof/rsa_pss_4096_sha384_mgf1_48_test.json");

const PSS_4096_SHA512_SALT_64: &str =
    include_str!("../../../testdata/wycheproof/rsa_pss_4096_sha512_mgf1_64_test.json");

const PSS_4096_SHA512_SALT_32: &str =
    include_str!("../../../testdata/wycheproof/rsa_pss_4096_sha512_mgf1_32_test.json");

/// `hex` as a Base64urlUInt takes it, in the fewest bytes (RFC 7518 §2): Wycheproof writes it as
/// a signed integer, with a zero in front when its first bit is set.
fn unsigned(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(unhex(hex)?
        .into_iter()
        .skip_while(|byte| *byte == 0)
        .collect())
}

/// The key of `group` as its JWK (RFC 7518 §6.3.1), written from its modulus and exponent since
/// not every group has one.
fn source(group: &Value) -> Result<String, Box<dyn Error>> {
    let public = group.get("publicKey").ok_or("no publicKey")?;

    Ok(json!({
        "kty": "RSA",
        "n": base64url(&unsigned(text(public, "modulus")?)?),
        "e": base64url(&unsigned(text(public, "publicExponent")?)?),
    })
    .to_string())
}

/// What reading the key of `group` gives: an exponent other than 65537, valid for Wycheproof, is
/// refused when read, as this crate takes no other.
fn refused_key(group: &Value) -> Result<Option<JwkErrors>, Box<dyn Error>> {
    let public = group.get("publicKey").ok_or("no publicKey")?;

    if unsigned(text(public, "publicExponent")?)? == [1, 0, 1] {
        Ok(None)
    } else {
        Ok(Some(JwkErrors::Classification(
            ClassificationErrors::RsaKey(RsaKeyErrors::UnsupportedExponent),
        )))
    }
}

/// What verifying `test` of `group` gives for a PSS whose hash is `bytes` long: a salt of another
/// length, valid for Wycheproof, is refused, since RFC 7518 §3.5 makes it as long as the hash.
fn expected_salt(
    group: &Value,
    test: &Value,
    bytes: usize,
) -> Result<Result<(), VerifierErrors>, Box<dyn Error>> {
    if count(group, "sLen")? == bytes {
        expected(test)
    } else {
        Ok(Err(VerifierErrors::InvalidSignature))
    }
}

/// Among them: padding written another way (BER, ASN.1 that hides bytes, a DigestInfo of another
/// hash or of none), signatures of `n` added, of a zero dropped and empty, and keys of `e = 3`. The
/// one without the `NULL` of its DigestInfo, `acceptable` for Wycheproof, is refused: the encoded
/// message is checked whole.
#[test]
fn rs256_verifies_only_what_wycheproof_finds_valid() -> Result<(), Box<dyn Error>> {
    for vectors in [PKCS1_2048_SHA256, PKCS1_4096_SHA256] {
        let file: Value = serde_json::from_str(vectors)?;

        let mut checked = 0;

        for group in list(&file, "testGroups")? {
            let read = match Jwk::read_public(source(group)?.as_bytes()) {
                Ok(jwk) => Ok(jwk.bind::<Rs256>()?),

                Err(error) => Err(error),
            };

            let refused = refused_key(group)?;

            for test in list(group, "tests")? {
                let case = case(test)?;

                match (&read, &refused) {
                    (Err(error), Some(refused)) => assert_eq!(error, refused, "{case}"),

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

                    (Err(error), None) => {
                        return Err(format!("{case}: refused with {error:?}").into());
                    }
                }

                checked += 1;
            }
        }

        assert_eq!(checked, count(&file, "numberOfTests")?);
    }

    Ok(())
}

/// As RS256, with SHA-384.
#[test]
fn rs384_verifies_only_what_wycheproof_finds_valid() -> Result<(), Box<dyn Error>> {
    for vectors in [PKCS1_2048_SHA384, PKCS1_4096_SHA384] {
        let file: Value = serde_json::from_str(vectors)?;

        let mut checked = 0;

        for group in list(&file, "testGroups")? {
            let read = match Jwk::read_public(source(group)?.as_bytes()) {
                Ok(jwk) => Ok(jwk.bind::<Rs384>()?),

                Err(error) => Err(error),
            };

            let refused = refused_key(group)?;

            for test in list(group, "tests")? {
                let case = case(test)?;

                match (&read, &refused) {
                    (Err(error), Some(refused)) => assert_eq!(error, refused, "{case}"),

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

                    (Err(error), None) => {
                        return Err(format!("{case}: refused with {error:?}").into());
                    }
                }

                checked += 1;
            }
        }

        assert_eq!(checked, count(&file, "numberOfTests")?);
    }

    Ok(())
}

/// As RS256, with SHA-512.
#[test]
fn rs512_verifies_only_what_wycheproof_finds_valid() -> Result<(), Box<dyn Error>> {
    for vectors in [PKCS1_2048_SHA512, PKCS1_4096_SHA512] {
        let file: Value = serde_json::from_str(vectors)?;

        let mut checked = 0;

        for group in list(&file, "testGroups")? {
            let read = match Jwk::read_public(source(group)?.as_bytes()) {
                Ok(jwk) => Ok(jwk.bind::<Rs512>()?),

                Err(error) => Err(error),
            };

            let refused = refused_key(group)?;

            for test in list(group, "tests")? {
                let case = case(test)?;

                match (&read, &refused) {
                    (Err(error), Some(refused)) => assert_eq!(error, refused, "{case}"),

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

                    (Err(error), None) => {
                        return Err(format!("{case}: refused with {error:?}").into());
                    }
                }

                checked += 1;
            }
        }

        assert_eq!(checked, count(&file, "numberOfTests")?);
    }

    Ok(())
}

/// Among them: the special cases of the hash, signatures changed, salts of only zeros or ones, and
/// a PKCS #1 v1.5 signature where a PSS one goes.
#[test]
fn ps256_verifies_only_what_wycheproof_finds_valid() -> Result<(), Box<dyn Error>> {
    let file: Value = serde_json::from_str(PSS_2048_SHA256_SALT_32)?;

    let mut checked = 0;

    for group in list(&file, "testGroups")? {
        let jwk = Jwk::read_public(source(group)?.as_bytes())?.bind::<Ps256>()?;

        for test in list(group, "tests")? {
            let case = case(test)?;

            let message = unhex(text(test, "msg")?)?;

            let signature = unhex(text(test, "sig")?)?;

            assert_eq!(
                jwk.key().verify(&message, &signature),
                expected_salt(group, test, 32)?,
                "{case}"
            );

            checked += 1;
        }
    }

    assert_eq!(checked, count(&file, "numberOfTests")?);

    Ok(())
}

/// As PS256, with SHA-384.
#[test]
fn ps384_verifies_only_what_wycheproof_finds_valid() -> Result<(), Box<dyn Error>> {
    for vectors in [PSS_2048_SHA384_SALT_48, PSS_4096_SHA384_SALT_48] {
        let file: Value = serde_json::from_str(vectors)?;

        let mut checked = 0;

        for group in list(&file, "testGroups")? {
            let jwk = Jwk::read_public(source(group)?.as_bytes())?.bind::<Ps384>()?;

            for test in list(group, "tests")? {
                let case = case(test)?;

                let message = unhex(text(test, "msg")?)?;

                let signature = unhex(text(test, "sig")?)?;

                assert_eq!(
                    jwk.key().verify(&message, &signature),
                    expected_salt(group, test, 48)?,
                    "{case}"
                );

                checked += 1;
            }
        }

        assert_eq!(checked, count(&file, "numberOfTests")?);
    }

    Ok(())
}

/// As PS256, with SHA-512. Every signature with a salt of 32 bytes, valid for Wycheproof, is
/// refused.
#[test]
fn ps512_verifies_only_what_wycheproof_finds_valid() -> Result<(), Box<dyn Error>> {
    for vectors in [PSS_4096_SHA512_SALT_64, PSS_4096_SHA512_SALT_32] {
        let file: Value = serde_json::from_str(vectors)?;

        let mut checked = 0;

        for group in list(&file, "testGroups")? {
            let jwk = Jwk::read_public(source(group)?.as_bytes())?.bind::<Ps512>()?;

            for test in list(group, "tests")? {
                let case = case(test)?;

                let message = unhex(text(test, "msg")?)?;

                let signature = unhex(text(test, "sig")?)?;

                assert_eq!(
                    jwk.key().verify(&message, &signature),
                    expected_salt(group, test, 64)?,
                    "{case}"
                );

                checked += 1;
            }
        }

        assert_eq!(checked, count(&file, "numberOfTests")?);
    }

    Ok(())
}
