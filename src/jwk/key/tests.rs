use serde_json::Value;

use serde_json::json;

use crate::jwa::Es256;

use crate::jwa::Hs256;

use crate::jwa::Rs256;

use crate::jwa::Ed25519;

use crate::jwa::Algorithm;

use crate::jwa::SigningAlgorithm as Sig;

use crate::jwa::KeyManagementAlgorithm as Km;

use crate::key::Public;

use crate::key::Secret;

use crate::key::Private;

use crate::jwk::fit::FitErrors;

use crate::jwk::members::KeyAlg;

use crate::jwk::members::KeyOp;

use crate::jwk::raw::RawJwkErrors;

use crate::jwk::members::KidErrors;

use crate::jwk::key_types::Exports;

use crate::jwk::members::KeyUseErrors;

use crate::jwk::thumbprint::Thumbprint;

use crate::jwk::key_types::AnyPublicKey;

use crate::jwk::members::KeyMetadataErrors;

use crate::jwk::decoding::JwkDecodingErrors;

use crate::jwk::key_types::ClassificationErrors;

use super::Jwk;

use super::JwkErrors;

// RFC 7517 A.1 and A.2, the P-256 key.
const EC_X: &str = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4";

const EC_Y: &str = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM";

const EC_D: &str = "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE";

// RFC 8037 A.1.
const OKP_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

// RFC 7517 A.2, the RSA key.
const RSA_N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";

const RSA_E: &str = "AQAB";

const RSA_D: &str = "X4cTteJY_gn4FYPsXB8rdXix5vwsg1FLN5E3EaG6RJoVH-HLLKD9M7dx5oo7GURknchnrRweUkC7hT5fJLM0WbFAKNLWY2vv7B6NqXSzUvxT0_YSfqijwp3RTzlBaCxWp4doFk5N2o8Gy_nHNKroADIkJ46pRUohsXywbReAdYaMwFs9tv8d_cPVY3i07a3t8MN6TNwm0dSawm9v47UiCl3Sk5ZiG7xojPLu4sbg1U2jx4IBTNBznbJSzFHK66jT8bgkuqsk0GjskDJk19Z4qwjwbsnn4j2WBii3RL-Us2lGVkY8fkFzme1z0HbIkfz0Y6mqnOYtqc0X4jfcKoAC8Q";

const RSA_P: &str = "83i-7IvMGXoMXCskv73TKr8637FiO7Z27zv8oj6pbWUQyLPQBQxtPVnwD20R-60eTDmD2ujnMt5PoqMrm8RfmNhVWDtjjMmCMjOpSXicFHj7XOuVIYQyqVWlWEh6dN36GVZYk93N8Bc9vY41xy8B9RzzOGVQzXvNEvn7O0nVbfs";

const RSA_Q: &str = "3dfOR9cuYq-0S-mkFLzgItgMEfFzB2q3hWehMuG0oCuqnb3vobLyumqjVZQO1dIrdwgTnCdpYzBcOfW5r370AFXjiWft_NGEiovonizhKpo9VVS78TzFgxkIdrecRezsZ-1kYd_s1qDbxtkDEgfAITAG9LUnADun4vIcb6yelxk";

const RSA_DP: &str = "G4sPXkc6Ya9y8oJW9_ILj4xuppu0lzi_H7VTkS8xj5SdX3coE0oimYwxIi2emTAue0UOa5dpgFGyBJ4c8tQ2VF402XRugKDTP8akYhFo5tAA77Qe_NmtuYZc3C3m3I24G2GvR5sSDxUyAN2zq8Lfn9EUms6rY3Ob8YeiKkTiBj0";

const RSA_DQ: &str = "s9lAH9fggBsoFR8Oac2R_E2gw282rT2kGOAhvIllETE1efrA6huUUvMfBcMpn8lqeW6vzznYY5SSQF7pMdC_agI3nG8Ibp1BUb0JUiraRNqUfLhcQb_d9GF4Dh7e74WbRsobRonujTYN1xCaP6TO61jvWrX-L18txXw494Q_cgk";

const RSA_QI: &str = "GyM_p6JrXySiz1toFgKbWV-JdI3jQ4ypu9rbMWx3rQJBfmt0FoYzgUIZEVFEcOqwemRN81zoDAaa-Bk0KWNGDjJHZDdDmFhW3AN7lI-puxk_mHZGJ11rxyR8O55XLSe3SPmRfKwZI6yU24ZxvQKFYItdldUKGzO6Ia6zTKhAVRU";

// RFC 7517 A.3, the HMAC key of RFC 7515 A.1.
const OCT_K: &str =
    "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";

fn bytes(value: Value) -> Vec<u8> {
    value.to_string().into_bytes()
}

fn public(value: Value) -> Result<Jwk<Public>, JwkErrors> {
    Jwk::read_public(&bytes(value))
}

fn private(value: Value) -> Result<Jwk<Private>, JwkErrors> {
    Jwk::read_private(&bytes(value))
}

fn secret(value: Value) -> Result<Jwk<Secret>, JwkErrors> {
    Jwk::read_secret(&bytes(value))
}

fn refused_public(value: Value) -> JwkErrors {
    match public(value) {
        Ok(_) => panic!("read"),

        Err(error) => error,
    }
}

fn sig(alg: Sig) -> KeyAlg {
    KeyAlg::from(Algorithm::Signing(alg))
}

fn ecdh_es() -> Vec<KeyAlg> {
    [
        Km::EcdhEs,
        Km::EcdhEsA128Kw,
        Km::EcdhEsA192Kw,
        Km::EcdhEsA256Kw,
    ]
    .map(|alg| KeyAlg::from(Algorithm::KeyManagement(alg)))
    .to_vec()
}

#[test]
fn a_public_key_is_read_with_its_kid_and_candidates() {
    let jwk = public(json!({
        "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y, "kid": "2026-11", "alg": "ES256",
    }))
    .unwrap();

    assert_eq!(jwk.kid(), Some("2026-11"));

    assert!(matches!(jwk.held.material, AnyPublicKey::Ec(_)));

    assert_eq!(jwk.held.candidates.algs(), [sig(Sig::Es256)]);
}

#[test]
fn an_ecdh_public_key_as_webcrypto_exports_it_is_read() {
    let jwk = public(json!({
        "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y, "key_ops": [], "ext": true,
    }))
    .unwrap();

    assert_eq!(jwk.held.candidates.algs(), ecdh_es());
}

#[test]
fn each_stage_refuses_with_its_own_error() {
    assert_eq!(
        Jwk::read_public(b"[]").err(),
        Some(JwkErrors::Decoding(JwkDecodingErrors::NotAnObject))
    );

    assert_eq!(
        refused_public(json!({ "crv": "P-256", "x": EC_X, "y": EC_Y })),
        JwkErrors::Raw(RawJwkErrors::MissingKty)
    );

    assert_eq!(
        refused_public(json!({ "kty": "OKP", "crv": "Ed25519", "x": OKP_X, "kid": "" })),
        JwkErrors::Kid(KidErrors::Empty)
    );

    assert_eq!(
        refused_public(json!({ "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y, "use": "both" })),
        JwkErrors::Metadata(KeyMetadataErrors::Use(KeyUseErrors::Unregistered))
    );

    assert_eq!(
        refused_public(json!({ "kty": "EC", "x": EC_X, "y": EC_Y })),
        JwkErrors::Classification(ClassificationErrors::MissingMember("crv"))
    );

    assert_eq!(
        refused_public(json!({ "kty": "OKP", "crv": "Ed25519", "x": OKP_X, "use": "enc" })),
        JwkErrors::Fit(FitErrors::UseAndKey)
    );
}

#[test]
fn the_bytes_are_judged_before_the_key() {
    assert_eq!(
        Jwk::read_public(br#"{"kty": "EC", "kty": "EC"}"#).err(),
        Some(JwkErrors::Decoding(JwkDecodingErrors::DuplicateMembers))
    );
}

#[test]
fn an_empty_kid_is_refused_in_every_mode() {
    let empty = Some(JwkErrors::Kid(KidErrors::Empty));

    assert_eq!(
        public(json!({ "kty": "OKP", "crv": "Ed25519", "x": OKP_X, "kid": "" })).err(),
        empty
    );

    assert_eq!(
        private(json!({ "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y, "d": EC_D, "kid": "" }))
            .err(),
        empty
    );

    assert_eq!(
        secret(json!({ "kty": "oct", "k": "GawgguFyGrWKav7AX4VKUg", "kid": "" })).err(),
        empty
    );
}

#[test]
fn the_metadata_are_judged_before_the_material_is_decoded() {
    assert_eq!(
        refused_public(json!({ "kty": "EC", "crv": "P-256", "x": "!!", "use": "both" })),
        JwkErrors::Metadata(KeyMetadataErrors::Use(KeyUseErrors::Unregistered))
    );
}

#[test]
fn a_private_key_read_as_public_is_refused_not_trimmed() {
    assert_eq!(
        refused_public(json!({ "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y, "d": EC_D })),
        JwkErrors::Classification(ClassificationErrors::SecretMember("d"))
    );
}

#[cfg(not(feature = "x509"))]
#[test]
fn certificate_members_are_dropped_unread() {
    let jwk = public(json!({
        "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y,
        "x5c": ["not a certificate"], "x5t": "x", "x5t#S256": "x", "x5u": "https://example.com",
    }))
    .unwrap();

    let mut p256 = vec![sig(Sig::Es256)];

    p256.extend(ecdh_es());

    assert_eq!(jwk.held.candidates.algs(), p256);
}

#[test]
fn the_symmetric_keys_of_rfc_7517_are_read_as_secret_by_their_size() {
    let hmac = secret(json!({
        "kty": "oct",
        "k": "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow",
        "kid": "HMAC key used in JWS spec Appendix A.1 example",
    }))
    .unwrap();

    assert_eq!(
        hmac.held.candidates.algs(),
        [Sig::Hs256, Sig::Hs384, Sig::Hs512].map(sig)
    );

    // The A128KW key: no JWE yet, and 16 bytes are too short for any HS.
    assert_eq!(
        secret(json!({ "kty": "oct", "alg": "A128KW", "k": "GawgguFyGrWKav7AX4VKUg" })).err(),
        Some(JwkErrors::Fit(FitErrors::NoAlgorithm))
    );
}

#[test]
fn an_unbound_public_key_is_published_without_what_it_declared() {
    let jwk = public(json!({
        "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y, "kid": "2026-11", "alg": "ES256",
        "use": "sig",
    }))
    .unwrap();

    assert_eq!(
        jwk.to_public_json(),
        format!(r#"{{"crv":"P-256","kid":"2026-11","kty":"EC","x":"{EC_X}","y":"{EC_Y}"}}"#)
    );
}

#[test]
fn a_key_without_kid_is_published_without_one() {
    let jwk = public(json!({ "kty": "OKP", "crv": "Ed25519", "x": OKP_X })).unwrap();

    assert_eq!(
        jwk.to_public_json(),
        format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{OKP_X}"}}"#)
    );
}

#[test]
fn a_private_key_publishes_its_public_key_and_never_d() {
    let jwk = private(json!({
        "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y, "d": EC_D, "kid": "2026-11",
    }))
    .unwrap();

    let json = jwk.to_public_json();

    assert_eq!(
        json,
        format!(r#"{{"crv":"P-256","kid":"2026-11","kty":"EC","x":"{EC_X}","y":"{EC_Y}"}}"#)
    );

    assert!(!json.contains(EC_D));
}

#[test]
fn a_bound_key_publishes_the_alg_it_is_bound_to_and_its_use() {
    let jwk = private(json!({
        "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y, "d": EC_D, "kid": "2026-11",
    }))
    .unwrap()
    .bind::<Es256>()
    .unwrap();

    let expected = format!(
        r#"{{"alg":"ES256","crv":"P-256","kid":"2026-11","kty":"EC","use":"sig","x":"{EC_X}","y":"{EC_Y}"}}"#
    );

    assert_eq!(jwk.to_public_json(), expected);

    assert_eq!(jwk.public().to_public_json(), expected);
}

#[test]
fn what_a_key_was_declared_to_do_is_kept_after_it_is_read_and_bound() {
    let jwk = Jwk::read_secret(
        br#"{"kty": "oct", "key_ops": ["verify"],
            "k": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}"#,
    )
    .unwrap();

    assert_eq!(
        jwk.key_ops.as_ref().map(|ops| ops.ops()),
        Some(&[KeyOp::Verify][..])
    );

    let bound = jwk.bind::<Hs256>().unwrap();

    assert_eq!(
        bound.key_ops.as_ref().map(|ops| ops.ops()),
        Some(&[KeyOp::Verify][..])
    );
}

#[test]
fn the_public_key_of_a_private_one_declares_on_its_side_what_the_private_one_declared() {
    // RFC 8037 A.1.
    let signer = Jwk::read_private(
        br#"{"kty": "OKP", "crv": "Ed25519", "key_ops": ["sign", "verify"],
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
            "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#,
    )
    .unwrap()
    .bind::<Ed25519>()
    .unwrap();

    let verifier = signer.public();

    assert_eq!(
        verifier.key_ops.as_ref().map(|ops| ops.ops()),
        Some(&[KeyOp::Verify][..])
    );
}

#[test]
fn a_bound_key_publishes_its_key_ops_on_the_public_side_with_its_use() {
    let jwk = private(json!({
        "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y, "d": EC_D, "kid": "2026-11",
        "key_ops": ["sign", "verify"],
    }))
    .unwrap()
    .bind::<Es256>()
    .unwrap();

    let expected = format!(
        r#"{{"alg":"ES256","crv":"P-256","key_ops":["verify"],"kid":"2026-11","kty":"EC","use":"sig","x":"{EC_X}","y":"{EC_Y}"}}"#
    );

    assert_eq!(jwk.to_public_json(), expected);

    assert_eq!(jwk.public().to_public_json(), expected);

    let read = Jwk::read_public(expected.as_bytes()).unwrap();

    assert_eq!(
        read.key_ops.as_ref().map(|ops| ops.ops()),
        Some(&[KeyOp::Verify][..])
    );
}

#[test]
fn an_unbound_key_is_published_without_its_key_ops() {
    let jwk = public(json!({
        "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y, "kid": "2026-11",
        "key_ops": ["verify"],
    }))
    .unwrap();

    assert_eq!(
        jwk.to_public_json(),
        format!(r#"{{"crv":"P-256","kid":"2026-11","kty":"EC","x":"{EC_X}","y":"{EC_Y}"}}"#)
    );
}

#[test]
fn with_kid_takes_the_thumbprint_of_what_a_key_read_unbound_holds() {
    let jwk = public(json!({ "kty": "OKP", "crv": "Ed25519", "x": OKP_X }))
        .unwrap()
        .with_kid(Thumbprint::of)
        .unwrap();

    assert_eq!(jwk.kid(), Some(jwk.thumbprint().to_string().as_str()));

    let jwk = private(json!({
        "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y, "d": EC_D,
    }))
    .unwrap()
    .with_kid(Thumbprint::of)
    .unwrap();

    let its_public = public(json!({ "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y })).unwrap();

    assert_eq!(
        jwk.kid(),
        Some(its_public.thumbprint().to_string().as_str())
    );
}

#[test]
fn the_private_ec_key_of_rfc_7517_a_2_is_written_with_its_alg_and_use() {
    // Without the `use` of the RFC, `enc`: bound here to sign.
    let jwk = private(json!({
        "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y, "d": EC_D, "kid": "1",
    }))
    .unwrap()
    .bind::<Es256>()
    .unwrap();

    assert_eq!(
        jwk.into_private_json().unwrap().as_str(),
        format!(
            r#"{{"alg":"ES256","crv":"P-256","d":"{EC_D}","kid":"1","kty":"EC","use":"sig","x":"{EC_X}","y":"{EC_Y}"}}"#
        )
    );
}

/// The members a bound key exports are those of its key and nothing of its JWK: `alg` only where
/// its type carries it (AKP), the JWK adds it when written.
#[test]
fn a_bound_key_exports_the_members_of_its_key_alone() {
    let jwk = private(json!({
        "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y, "d": EC_D, "kid": "1",
    }))
    .unwrap()
    .bind::<Es256>()
    .unwrap();

    let members = jwk.key().private_members().unwrap();

    let names: Vec<&str> = members.iter().map(|(name, _)| name).collect();

    assert_eq!(names, ["crv", "d", "kty", "x", "y"]);
}

#[test]
fn the_private_rsa_key_of_rfc_7517_a_2_is_written_back_as_it_came_with_its_use() {
    let source = json!({
        "kty": "RSA", "n": RSA_N, "e": RSA_E, "d": RSA_D, "p": RSA_P, "q": RSA_Q,
        "dp": RSA_DP, "dq": RSA_DQ, "qi": RSA_QI, "alg": "RS256", "kid": "2011-04-29",
    });

    let jwk = private(source.clone()).unwrap().bind::<Rs256>().unwrap();

    let written: Value = serde_json::from_str(&jwk.into_private_json().unwrap()).unwrap();

    let mut expected = source;

    expected
        .as_object_mut()
        .unwrap()
        .insert("use".to_owned(), json!("sig"));

    assert_eq!(written, expected);
}

#[test]
fn the_hmac_key_of_rfc_7517_a_3_is_written_with_its_alg_and_use() {
    // The other key of A.3 is for A128KW, not for a MAC.
    let jwk = secret(json!({
        "kty": "oct", "k": OCT_K, "kid": "HMAC key used in JWS spec Example A.1",
    }))
    .unwrap()
    .bind::<Hs256>()
    .unwrap();

    assert_eq!(
        jwk.into_private_json().unwrap().as_str(),
        format!(
            r#"{{"alg":"HS256","k":"{OCT_K}","kid":"HMAC key used in JWS spec Example A.1","kty":"oct","use":"sig"}}"#
        )
    );
}

#[test]
fn a_private_key_is_written_with_its_key_ops_as_they_were_declared() {
    let jwk = private(json!({
        "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y, "d": EC_D,
        "key_ops": ["sign", "verify"],
    }))
    .unwrap()
    .bind::<Es256>()
    .unwrap();

    assert_eq!(
        jwk.into_private_json().unwrap().as_str(),
        format!(
            r#"{{"alg":"ES256","crv":"P-256","d":"{EC_D}","key_ops":["sign","verify"],"kty":"EC","use":"sig","x":"{EC_X}","y":"{EC_Y}"}}"#
        )
    );
}
