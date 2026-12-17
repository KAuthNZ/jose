use crate::jws::Jws;

use crate::key::Key;

use crate::base64url;

use crate::jwa::Hs256;

use crate::key::Secret;

use crate::jws::Signer;

use crate::jws::TokenType;

use crate::jws::Extensions;

use crate::jws::CompactErrors;

use crate::jws::VerifierErrors;

use crate::jws::VerificationErrors;

use crate::jws::HeaderRequirementErrors;

use super::UnverifiedCompactDetached;

use crate::jws::verification::mode::ModeErrors;

/// RFC 7520 §4.5, Figure 41: HS256 over the payload of the cookbook, left out of the token.
const RFC_7520_4_5_TOKEN: &str = "eyJhbGciOiJIUzI1NiIsImtpZCI6IjAxOGMwYWU1LTRkOWItNDcxYi1iZmQ2LWVlZjMxNGJjNzAzNyJ9..s0h6KThzkfBBBkLspW1h84VsJZFTsPPqMDA7g1Md7p0";

/// RFC 7520 §4, Figure 7: what every JWS of the cookbook signs, with its two U+2019.
const RFC_7520_PAYLOAD: &str = "It\u{2019}s a dangerous business, Frodo, going out your door. You step onto the road, and if you don't keep your feet, there\u{2019}s no knowing where you might be swept off to.";

/// RFC 7520 §4, Figure 8: the same payload, base64url-encoded.
const RFC_7520_PAYLOAD_ENCODED: &str = "SXTigJlzIGEgZGFuZ2Vyb3VzIGJ1c2luZXNzLCBGcm9kbywgZ29pbmcgb3V0IHlvdXIgZG9vci4gWW91IHN0ZXAgb250byB0aGUgcm9hZCwgYW5kIGlmIHlvdSBkb24ndCBrZWVwIHlvdXIgZmVldCwgdGhlcmXigJlzIG5vIGtub3dpbmcgd2hlcmUgeW91IG1pZ2h0IGJlIHN3ZXB0IG9mZiB0by4";

/// RFC 7520 §3.5, Figure 5: the `k` of its HMAC key.
const RFC_7520_3_5_K: &str = "hJtXIZ2uSN5kbQfbtTNWbpdmhkV8FJG-Onbc6mxCcYg";

/// RFC 7797 §4.1, `{"alg":"HS256"}` signing `$.02`: the token the form cases are cut from.
const HEADER: &str = "eyJhbGciOiJIUzI1NiJ9";

const PAYLOAD: &str = "JC4wMg";

const SIGNATURE: &str = "5mvfOroL-g7HyqJoozehmsaqmvTYGEq5jTI1gVvoEoQ";

/// RFC 7797 §4.2: `{"alg":"HS256","b64":false,"crit":["b64"]}`.
const UNENCODED_HEADER: &str = "eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19";

fn error_of(token: &str) -> Option<CompactErrors> {
    UnverifiedCompactDetached::read(token).err()
}

fn rfc_7520_key() -> Key<Secret<Hs256>> {
    Key::from_bytes(&base64url::decode(RFC_7520_3_5_K).unwrap()).unwrap()
}

fn refusal_of(token: &str, payload: &[u8]) -> Option<VerificationErrors> {
    Jws::verifier(token)
        .compact_detached()
        .unwrap()
        .payload(payload)
        .verify(&rfc_7520_key())
        .err()
}

/// Signed with the key of RFC 7520 §3.5: `typ` `at+jwt`, `$.02` left out.
fn access_token() -> String {
    Jws::signer()
        .compact_detached()
        .headers()
        .typ::<AccessToken>()
        .payload("$.02")
        .sign(&rfc_7520_key())
        .unwrap()
}

struct Jwt;

impl TokenType for Jwt {
    const TYP: &'static str = "JWT";
}

struct AccessToken;

impl TokenType for AccessToken {
    const TYP: &'static str = "at+jwt";
}

/// RFC 7520 §4.5 through the whole chain, with the key of its §3.5 and the payload of its §4.
#[test]
fn verifies_the_jws_of_rfc_7520_section_4_5() {
    let header = Jws::verifier(RFC_7520_4_5_TOKEN)
        .compact_detached()
        .unwrap()
        .payload(RFC_7520_PAYLOAD.as_bytes())
        .verify(&rfc_7520_key())
        .unwrap();

    assert_eq!(header.kid(), Some("018c0ae5-4d9b-471b-bfd6-eef314bc7037"));
}

/// The signature is over the payload given, encoded once: another one, none, or the one already
/// encoded (Figure 8) is refused by the signature.
#[test]
fn the_payload_given_is_the_one_signed() {
    for payload in [
        RFC_7520_PAYLOAD.replace("Frodo", "Sam"),
        String::new(),
        RFC_7520_PAYLOAD_ENCODED.to_owned(),
    ] {
        assert_eq!(
            refusal_of(RFC_7520_4_5_TOKEN, payload.as_bytes()),
            Some(VerificationErrors::Verifier(
                VerifierErrors::InvalidSignature
            )),
            "{payload}"
        );
    }
}

/// The token of RFC 7797 §4.1 with its payload inside, also with `b64: false`: that its payload is
/// inside is said before its `b64`.
#[test]
fn a_payload_inside_is_not_read_as_detached() {
    for token in [
        format!("{HEADER}.{PAYLOAD}.{SIGNATURE}"),
        format!("{UNENCODED_HEADER}.{PAYLOAD}.{SIGNATURE}"),
    ] {
        assert_eq!(
            error_of(&token),
            Some(CompactErrors::Mode(ModeErrors::AttachedPayload)),
            "{token}"
        );
    }
}

/// RFC 7797 §4.2: detached, but signed over the payload as it is, not encoded.
#[test]
fn an_unencoded_payload_is_not_read_as_encoded() {
    assert_eq!(
        error_of(&format!(
            "{UNENCODED_HEADER}..A5dxf2s96_n5FLueVuW1Z_vh161FwXZC4YLPff6dmDY"
        )),
        Some(CompactErrors::Mode(ModeErrors::UnencodedPayload))
    );
}

/// Unused bits set, a length no encoder gives, the standard alphabet, padding.
#[test]
fn the_signature_is_only_canonical_base64url() {
    for signature in ["Zh", "Zm9vY", "Zm+v", "Zg=="] {
        assert_eq!(
            error_of(&format!("{HEADER}..{signature}")),
            Some(CompactErrors::SignatureNotBase64Url),
            "{signature}"
        );
    }
}

/// What `headers()` requires is checked in its own step: the `typ` asked for (RFC 8725 §3.11).
#[test]
fn what_headers_requires_is_checked() {
    let key = rfc_7520_key();

    let token = access_token();

    let headers = || {
        Jws::verifier(&token)
            .compact_detached()
            .unwrap()
            .payload(b"$.02")
            .headers()
    };

    assert_eq!(
        headers().typ::<AccessToken>().unwrap().verify(&key).err(),
        None
    );

    assert_eq!(
        headers().typ::<Jwt>().err(),
        Some(HeaderRequirementErrors::TypMismatch)
    );
}

/// The extension of the example of RFC 7515 §4.1.11.
struct Exp;

impl Extensions for Exp {
    const NAMES: &'static [&'static str] = &["exp"];
}

/// Signed by hand with the key of RFC 7520 §3.5: the header as written, `$.02` left out.
fn signed_apart(header: &str) -> String {
    let header = base64url::encode(header.as_bytes());

    let input = format!("{header}.{}", base64url::encode(b"$.02"));

    let signature = rfc_7520_key().sign(input.as_bytes()).unwrap();

    format!("{header}..{}", base64url::encode(&signature))
}

/// RFC 7515 §4.1.11 in this mode too: an extension is verified only once understood.
#[test]
fn an_extension_is_verified_only_once_understood() {
    let key = rfc_7520_key();

    let token = signed_apart(r#"{"alg":"HS256","crit":["exp"],"exp":1363284000}"#);

    let headers = || {
        Jws::verifier(&token)
            .compact_detached()
            .unwrap()
            .payload(b"$.02")
            .headers()
    };

    assert_eq!(
        refusal_of(&token, b"$.02"),
        Some(VerificationErrors::CritNotUnderstood)
    );

    assert_eq!(
        headers().verify(&key).err(),
        Some(VerificationErrors::CritNotUnderstood)
    );

    assert_eq!(
        headers().extensions::<Exp>().unwrap().verify(&key).err(),
        None
    );
}
