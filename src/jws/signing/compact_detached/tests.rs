use crate::jws::Jws;

use crate::base64url;

use crate::header::ProtectedHeader;

use crate::jws::signing::tests::rfc_7515_a_1;

use super::CompactDetachedSigning;

/// RFC 7515 Appendix F: the token of RFC 7797 §4.1 with its second part made empty, and the
/// same signature.
#[test]
fn hs256_signs_the_jws_of_rfc_7797_section_4_1_without_its_payload() {
    let token = CompactDetachedSigning::new(ProtectedHeader::default(), b"$.02".to_vec())
        .sign(&rfc_7515_a_1());

    assert_eq!(
        token.as_deref(),
        Ok("eyJhbGciOiJIUzI1NiJ9..5mvfOroL-g7HyqJoozehmsaqmvTYGEq5jTI1gVvoEoQ")
    );
}

/// The signing input is still `header.`, with its dot: the signature is the HMAC-SHA256 of
/// `eyJhbGciOiJIUzI1NiJ9.` with the key of RFC 7515 A.1, worked out apart with openssl.
#[test]
fn an_empty_payload_is_signed() {
    let token =
        CompactDetachedSigning::new(ProtectedHeader::default(), Vec::new()).sign(&rfc_7515_a_1());

    assert_eq!(
        token.as_deref(),
        Ok("eyJhbGciOiJIUzI1NiJ9..OseJwguM7Xc9AlxQtHOCBgo6qFRlXh5mw2ZmelT4y44")
    );
}

/// The header made by `headers()` is the one signed; without it, only `alg`, and the token is the
/// one of RFC 7797 §4.1 without its payload.
#[test]
fn the_header_built_is_the_one_signed() {
    let key = rfc_7515_a_1();

    let with_headers = Jws::signer()
        .compact_detached()
        .headers()
        .kid("k1")
        .payload("$.02")
        .sign(&key)
        .unwrap();

    let without = Jws::signer().compact_detached().payload("$.02").sign(&key);

    let (header, _) = with_headers.split_once('.').unwrap();

    assert_eq!(
        base64url::decode(header).unwrap(),
        br#"{"alg":"HS256","kid":"k1"}"#
    );

    assert_eq!(
        without.as_deref(),
        Ok("eyJhbGciOiJIUzI1NiJ9..5mvfOroL-g7HyqJoozehmsaqmvTYGEq5jTI1gVvoEoQ")
    );
}
