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

use super::UnverifiedUnencodedDetached;

use crate::jws::verification::mode::ModeErrors;

/// The secret RFC 7515 A.1 signs its HS256 example with, and RFC 7797 §4 its own.
const RFC_7515_A_1_SECRET: &str =
    "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";

/// RFC 7797 §4.2: `{"alg":"HS256","b64":false,"crit":["b64"]}`, and its signature over `$.02` as
/// it is, its `.` included.
const UNENCODED_HEADER: &str = "eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19";

const UNENCODED_SIGNATURE: &str = "A5dxf2s96_n5FLueVuW1Z_vh161FwXZC4YLPff6dmDY";

/// RFC 7797 §4.1, `{"alg":"HS256"}` signing `$.02` encoded: the token the form cases are cut from.
const HEADER: &str = "eyJhbGciOiJIUzI1NiJ9";

const PAYLOAD: &str = "JC4wMg";

const SIGNATURE: &str = "5mvfOroL-g7HyqJoozehmsaqmvTYGEq5jTI1gVvoEoQ";

fn error_of(token: &str) -> Option<CompactErrors> {
    UnverifiedUnencodedDetached::read(token).err()
}

fn rfc_7515_a_1_key() -> Key<Secret<Hs256>> {
    Key::from_bytes(&base64url::decode(RFC_7515_A_1_SECRET).unwrap()).unwrap()
}

fn rfc_7797_4_2_token() -> String {
    format!("{UNENCODED_HEADER}..{UNENCODED_SIGNATURE}")
}

fn refusal_of(token: &str, payload: &[u8]) -> Option<VerificationErrors> {
    Jws::verifier(token)
        .unencoded_detached()
        .unwrap()
        .payload(payload)
        .verify(&rfc_7515_a_1_key())
        .err()
}

/// Signed with the key of RFC 7515 A.1: `typ` `at+jwt`, `$.02` left out.
fn access_token() -> String {
    Jws::signer()
        .unencoded_detached()
        .headers()
        .typ::<AccessToken>()
        .payload("$.02")
        .sign(&rfc_7515_a_1_key())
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

/// RFC 7797 §4.2 through the whole chain: `$.02` signed as it is, with `b64` in `crit` and
/// understood without asking.
#[test]
fn verifies_the_jws_of_rfc_7797_section_4_2() {
    let header = Jws::verifier(&rfc_7797_4_2_token())
        .unencoded_detached()
        .unwrap()
        .payload(b"$.02")
        .verify(&rfc_7515_a_1_key())
        .unwrap();

    assert!(!header.b64());
}

/// The signature is over the payload given as it is: another one, none, or the one encoded (the
/// input of RFC 7797 §4.1) is refused by the signature.
#[test]
fn the_payload_given_is_signed_as_it_is() {
    for payload in [b"$.03".as_slice(), b"", PAYLOAD.as_bytes()] {
        assert_eq!(
            refusal_of(&rfc_7797_4_2_token(), payload),
            Some(VerificationErrors::Verifier(
                VerifierErrors::InvalidSignature
            )),
            "{payload:?}"
        );
    }
}

/// With its payload inside, unencoded or not: that its payload is inside is said before its
/// `b64`.
#[test]
fn a_payload_inside_is_not_read_as_detached() {
    for token in [
        format!("{UNENCODED_HEADER}.{PAYLOAD}.{UNENCODED_SIGNATURE}"),
        format!("{HEADER}.{PAYLOAD}.{SIGNATURE}"),
    ] {
        assert_eq!(
            error_of(&token),
            Some(CompactErrors::Mode(ModeErrors::AttachedPayload)),
            "{token}"
        );
    }
}

/// RFC 7797 §4.1 detached: no `b64`, so signed over the payload encoded, not as it is.
#[test]
fn an_encoded_payload_is_not_read_as_unencoded() {
    assert_eq!(
        error_of(&format!("{HEADER}..{SIGNATURE}")),
        Some(CompactErrors::Mode(ModeErrors::EncodedPayload))
    );
}

/// Unused bits set, a length no encoder gives, the standard alphabet, padding.
#[test]
fn the_signature_is_only_canonical_base64url() {
    for signature in ["Zh", "Zm9vY", "Zm+v", "Zg=="] {
        assert_eq!(
            error_of(&format!("{UNENCODED_HEADER}..{signature}")),
            Some(CompactErrors::SignatureNotBase64Url),
            "{signature}"
        );
    }
}

/// What `headers()` requires is checked in its own step: the `typ` asked for (RFC 8725 §3.11), with
/// `b64` in `crit`, understood without asking.
#[test]
fn what_headers_requires_is_checked() {
    let key = rfc_7515_a_1_key();

    let token = access_token();

    let headers = || {
        Jws::verifier(&token)
            .unencoded_detached()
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

/// Signed by hand with the key of RFC 7515 A.1: the header as written, `$.02` left out and signed
/// as it is.
fn signed_apart(header: &str) -> String {
    let header = base64url::encode(header.as_bytes());

    let mut input = format!("{header}.").into_bytes();

    input.extend_from_slice(b"$.02");

    let signature = rfc_7515_a_1_key().sign(&input).unwrap();

    format!("{header}..{}", base64url::encode(&signature))
}

/// RFC 7515 §4.1.11 in this mode too: an extension next to `b64` is verified only once
/// understood; `b64` needs no asking.
#[test]
fn an_extension_is_verified_only_once_understood() {
    let key = rfc_7515_a_1_key();

    let token =
        signed_apart(r#"{"alg":"HS256","b64":false,"crit":["b64","exp"],"exp":1363284000}"#);

    let headers = || {
        Jws::verifier(&token)
            .unencoded_detached()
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
