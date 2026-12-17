use crate::base64url;

use crate::jwk::KidErrors;

use crate::jwk::JwkErrors;

use crate::jws::Unverified;

use crate::header::AlgErrors;

use crate::header::B64Errors;

use crate::header::CtyErrors;

use crate::header::TypErrors;

use crate::header::CritErrors;

use crate::header::HeaderErrors;

use crate::jwk::EcCurveErrors;

use crate::jwa::SigningAlgorithm;

use crate::header::MAX_HEADER_LEN;

use crate::jwk::ClassificationErrors;

use crate::header::HeaderDecodingErrors;

use super::Header;

use super::HeaderReadErrors;

fn read(json: &str) -> Result<Header<Unverified>, HeaderReadErrors> {
    Header::read(&base64url::encode(json.as_bytes()))
}

/// Each `(json, error)` refused with that error.
fn refused<const N: usize>(cases: [(&str, HeaderReadErrors); N]) {
    for (json, error) in cases {
        assert_eq!(read(json), Err(error), "{json}");
    }
}

/// RFC 7515 A.1: the header as encoded there, with its line break and spaces.
#[test]
fn reads_the_header_of_rfc_7515_appendix_a_1() {
    let header = Header::read("eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9").unwrap();

    assert_eq!(header.alg(), SigningAlgorithm::Hs256);

    assert_eq!(header.typ(), Some("JWT"));

    assert!(header.b64());
}

/// RFC 7797 §4.2: `b64: false` with `b64` in `crit`.
#[test]
fn reads_the_header_of_rfc_7797_section_4_2() {
    let header = Header::read("eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19").unwrap();

    assert!(!header.b64());

    assert_eq!(header.crit(), ["b64"]);

    assert!(header.extra().is_empty());
}

/// RFC 8037 A.4: `EdDSA`, read as `Ed25519`.
#[test]
fn reads_the_header_of_rfc_8037_appendix_a_4() {
    let header = Header::read("eyJhbGciOiJFZERTQSJ9").unwrap();

    assert_eq!(header.alg(), SigningAlgorithm::Ed25519);
}

/// The example of RFC 7515 §4.1.11: what `crit` lists stays in the header with its value.
#[test]
fn reads_the_crit_example_of_rfc_7515_section_4_1_11() {
    let header = read(r#"{"alg":"ES256","crit":["exp"],"exp":1363284000}"#).unwrap();

    assert_eq!(header.crit(), ["exp"]);

    assert_eq!(header.extra().get("exp"), Some(&1_363_284_000.into()));
}

#[test]
fn every_registered_parameter_is_read_into_its_place() {
    let header = read(
        r#"{"alg":"HS256","typ":"at+jwt","cty":"JWT","kid":"k1",
            "jku":"https://e.example/jwks","x5u":"https://e.example/cert",
            "x5c":["AQID"],"x5t":"AAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "x5t#S256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "jwk":{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
            "tenant":"acme"}"#,
    )
    .unwrap();

    assert_eq!(header.typ(), Some("at+jwt"));

    assert_eq!(header.cty(), Some("JWT"));

    assert_eq!(header.kid(), Some("k1"));

    assert_eq!(header.jku(), Some("https://e.example/jwks"));

    assert_eq!(header.x5u(), Some("https://e.example/cert"));

    assert_eq!(header.x5c(), Some(&["AQID".to_owned()][..]));

    assert_eq!(header.x5t(), Some("AAAAAAAAAAAAAAAAAAAAAAAAAAA"));

    assert_eq!(
        header.x5t_s256(),
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    );

    // The key of RFC 8037 A.2, with its thumbprint of A.3.
    assert_eq!(
        header.jwk().map(|jwk| jwk.thumbprint().to_string()),
        Some("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k".to_owned())
    );

    assert_eq!(header.extra().len(), 1);

    assert_eq!(header.extra().get("tenant"), Some(&"acme".into()));
}

/// Exactly the limit is read; one byte more is refused by the length of the encoded form.
#[test]
fn a_header_over_the_limit_is_refused() {
    let at_limit = |len: usize| {
        let pad = "x".repeat(len - r#"{"alg":"HS256","pad":""}"#.len());

        format!(r#"{{"alg":"HS256","pad":"{pad}"}}"#)
    };

    assert!(read(&at_limit(MAX_HEADER_LEN)).is_ok());

    assert_eq!(
        read(&at_limit(MAX_HEADER_LEN + 1)),
        Err(HeaderErrors::TooLarge.into())
    );
}

/// Nothing past the limit is decoded: an encoded header longer than any 16 KiB could be is
/// refused for its length, even made of bytes outside base64url.
#[test]
fn the_length_is_checked_before_decoding() {
    let encoded = "!".repeat(base64url::encoded_len(MAX_HEADER_LEN) + 1);

    assert_eq!(Header::read(&encoded), Err(HeaderErrors::TooLarge.into()));
}

/// `{"alg":"HS256" }`: 16 bytes, so its last character carries 4 unused bits. Read as it is; with
/// one of those bits set, padded, or with a byte outside base64url, refused. Otherwise one header
/// would have more than one encoding.
#[test]
fn a_header_that_is_not_canonical_base64url_is_refused() {
    assert!(Header::read("eyJhbGciOiJIUzI1NiIgfQ").is_ok());

    for encoded in [
        "eyJhbGciOiJIUzI1NiIgfR",
        "eyJhbGciOiJIUzI1NiIgfQ==",
        "eyJhbGciOiJIUzI1NiIgf+",
    ] {
        assert_eq!(
            Header::read(encoded),
            Err(HeaderDecodingErrors::NotBase64Url.into()),
            "{encoded}"
        );
    }
}

/// A name repeated, written plainly or escaped, in the header or in an object inside it, as its
/// `jwk`: two parsers that keep a different one would read two different headers, or two keys,
/// from the same signed bytes.
#[test]
fn a_header_that_is_not_a_json_object_or_repeats_a_name_is_refused() {
    refused([
        (r#"{"alg":"HS256""#, HeaderDecodingErrors::NotJson.into()),
        (
            r#"["alg","HS256"]"#,
            HeaderDecodingErrors::NotAnObject.into(),
        ),
        (
            r#"{"alg":"HS256","alg":"none"}"#,
            HeaderDecodingErrors::DuplicateParams.into(),
        ),
        (
            r#"{"alg":"HS256","\u0061lg":"none"}"#,
            HeaderDecodingErrors::DuplicateParams.into(),
        ),
        (
            r#"{"alg":"ES256","jwk":{"kty":"EC","x":"AAA","x":"BBB"}}"#,
            HeaderDecodingErrors::DuplicateParams.into(),
        ),
    ]);
}

/// The public key of RFC 7515 §4.1.3, read as any public JWK: a private one (RFC 9449 §4.2), a
/// secret or a point off its curve refuses the token when it is read, whatever the token is for.
#[test]
fn a_jwk_that_is_not_a_public_key_is_refused() {
    let jwk = |error| HeaderReadErrors::from(JwkErrors::Classification(error));

    refused([
        (
            // RFC 8037 A.1.
            r#"{"alg":"EdDSA","jwk":{"kty":"OKP","crv":"Ed25519",
                "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                "d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}}"#,
            jwk(ClassificationErrors::SecretMember("d")),
        ),
        (
            r#"{"alg":"HS256","jwk":{"kty":"oct",
                "k":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}}"#,
            jwk(ClassificationErrors::SecretMember("k")),
        ),
        (
            r#"{"alg":"HS256","jwk":{"kty":"oct"}}"#,
            jwk(ClassificationErrors::NoPublicSide),
        ),
        (
            // RFC 7518 C, its y one less: no longer a point of P-256.
            r#"{"alg":"ES256","jwk":{"kty":"EC","crv":"P-256",
                "x":"gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0",
                "y":"SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFppo"}}"#,
            jwk(ClassificationErrors::EcCurve(EcCurveErrors::NotOnCurve)),
        ),
    ]);
}

/// `none` is refused when read, as any name this library doesn't know: never compared, never
/// matched (RFC 8725 §2.1).
#[test]
fn an_alg_missing_not_a_string_or_unknown_is_refused() {
    refused([
        (r#"{"typ":"JWT"}"#, AlgErrors::Missing.into()),
        (r#"{"alg":256}"#, AlgErrors::Invalid.into()),
        (r#"{"alg":"none"}"#, AlgErrors::Unsupported.into()),
        (r#"{"alg":"hs256"}"#, AlgErrors::Unsupported.into()),
    ]);
}

/// RFC 7515 §4.1.11.
#[test]
fn a_crit_that_breaks_its_rules_is_refused() {
    refused([
        (
            r#"{"alg":"HS256","crit":"exp","exp":1}"#,
            CritErrors::Invalid.into(),
        ),
        (r#"{"alg":"HS256","crit":[1]}"#, CritErrors::Invalid.into()),
        (r#"{"alg":"HS256","crit":[]}"#, CritErrors::Empty.into()),
        (
            r#"{"alg":"HS256","crit":["kid"],"kid":"k1"}"#,
            CritErrors::RegisteredParam.into(),
        ),
        (
            r#"{"alg":"HS256","crit":["exp","exp"],"exp":1}"#,
            CritErrors::Duplicate.into(),
        ),
        (
            r#"{"alg":"HS256","crit":["exp"]}"#,
            CritErrors::MissingParam.into(),
        ),
        (
            r#"{"alg":"HS256","crit":["b64"]}"#,
            CritErrors::MissingParam.into(),
        ),
    ]);
}

/// `false` without `b64` in `crit` would let a receiver that doesn't know RFC 7797 read the
/// payload as encoded (§6). `true` may come without it.
#[test]
fn b64_false_needs_crit_and_true_does_not() {
    refused([
        (
            r#"{"alg":"HS256","b64":false}"#,
            B64Errors::WithoutCrit.into(),
        ),
        (
            r#"{"alg":"HS256","b64":false,"crit":["exp"],"exp":1}"#,
            B64Errors::WithoutCrit.into(),
        ),
        (
            r#"{"alg":"HS256","b64":"false","crit":["b64"]}"#,
            B64Errors::Invalid.into(),
        ),
    ]);

    assert!(read(r#"{"alg":"HS256","b64":true}"#).unwrap().b64());

    assert!(
        read(r#"{"alg":"HS256","b64":true,"crit":["b64"]}"#)
            .unwrap()
            .b64()
    );
}

/// The rules of the `kid` of a JWK: a NUL or a line break never reaches whoever logs it.
#[test]
fn a_kid_that_breaks_the_rules_of_a_jwk_is_refused() {
    refused([
        (
            r#"{"alg":"HS256","kid":1}"#,
            HeaderErrors::InvalidParam("kid").into(),
        ),
        (r#"{"alg":"HS256","kid":""}"#, KidErrors::Empty.into()),
        (
            r#"{"alg":"HS256","kid":"k1\u0000"}"#,
            KidErrors::NotPrintableAscii.into(),
        ),
        (
            r#"{"alg":"HS256","kid":"k1\n"}"#,
            KidErrors::NotPrintableAscii.into(),
        ),
    ]);
}

#[test]
fn a_registered_parameter_of_the_wrong_shape_is_refused() {
    let invalid = |name| HeaderErrors::InvalidParam(name).into();

    refused([
        (r#"{"alg":"HS256","typ":1}"#, TypErrors::Invalid.into()),
        (r#"{"alg":"HS256","cty":1}"#, CtyErrors::Invalid.into()),
        (r#"{"alg":"HS256","jku":1}"#, invalid("jku")),
        (r#"{"alg":"HS256","x5u":1}"#, invalid("x5u")),
        (r#"{"alg":"HS256","jwk":"AA"}"#, invalid("jwk")),
        (r#"{"alg":"HS256","x5c":"AQID"}"#, invalid("x5c")),
        (r#"{"alg":"HS256","x5c":[]}"#, invalid("x5c")),
        (r#"{"alg":"HS256","x5c":[""]}"#, invalid("x5c")),
        (r#"{"alg":"HS256","x5c":["AQ-_"]}"#, invalid("x5c")),
        (
            r#"{"alg":"HS256","x5t":"AAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
            invalid("x5t"),
        ),
        (
            r#"{"alg":"HS256","x5t#S256":"AAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
            invalid("x5t#S256"),
        ),
    ]);
}
