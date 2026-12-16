use std::cell::RefCell;

use crate::jws::Jws;

use crate::base64url;

use crate::jwa::Hs256;

use crate::jws::Signer;

use crate::jws::SignerErrors;

use crate::jwa::SigningAlgorithm;

use crate::header::ProtectedHeader;

use crate::jwa::TypedSigningAlgorithm;

use crate::jws::signing::tests::rfc_7515_a_1;

use super::UnencodedDetachedSigning;

/// An HS256 signer that keeps what it was asked to sign.
struct Keeps(RefCell<Vec<u8>>);

impl Signer for Keeps {
    fn alg(&self) -> SigningAlgorithm {
        Hs256::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        self.0.replace(signing_input.to_vec());

        Ok(vec![0; 32])
    }
}

/// The detached JWS of RFC 7797 §4.2: the header, written in the order of its names, is the one
/// of the RFC byte for byte, and `$.02` is signed as it is, its `.` included.
#[test]
fn hs256_signs_the_jws_of_rfc_7797_section_4_2() {
    let token = UnencodedDetachedSigning::new(ProtectedHeader::default(), b"$.02".to_vec())
        .sign(&rfc_7515_a_1());

    assert_eq!(
        token.as_deref(),
        Ok(concat!(
            "eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19",
            "..A5dxf2s96_n5FLueVuW1Z_vh161FwXZC4YLPff6dmDY",
        ))
    );
}

/// Bytes that are not UTF-8, a `.` and a line break: signed as they are, after `header.`.
#[test]
fn any_byte_of_the_payload_is_signed_as_it_is() {
    let key = Keeps(RefCell::default());

    UnencodedDetachedSigning::new(ProtectedHeader::default(), vec![0x00, b'.', 0xff, b'\n'])
        .sign(&key)
        .unwrap();

    assert_eq!(
        key.0.into_inner(),
        b"eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19.\x00.\xff\n"
    );
}

/// `b64` goes in `crit` whatever the caller put there, and first (RFC 7797 §6).
#[test]
fn b64_is_critical_next_to_the_params_of_the_caller() {
    let header = ProtectedHeader {
        crit: vec!["policy"],
        extra: vec![("policy", "strict".to_owned())],
        ..ProtectedHeader::default()
    };

    let token = UnencodedDetachedSigning::new(header, b"{}".to_vec())
        .sign(&rfc_7515_a_1())
        .unwrap();

    let (header, _) = token.split_once('.').unwrap();

    assert_eq!(
        base64url::decode(header).unwrap(),
        br#"{"alg":"HS256","b64":false,"crit":["b64","policy"],"policy":"strict"}"#
    );
}

/// The header made by `headers()` is the one signed, with `b64` next to it; without it, only `alg`
/// and `b64`, and the token is the one of RFC 7797 §4.2.
#[test]
fn the_header_built_is_the_one_signed() {
    let key = rfc_7515_a_1();

    let with_headers = Jws::signer()
        .unencoded_detached()
        .headers()
        .kid("k1")
        .payload("$.02")
        .sign(&key)
        .unwrap();

    let without = Jws::signer()
        .unencoded_detached()
        .payload("$.02")
        .sign(&key);

    let (header, _) = with_headers.split_once('.').unwrap();

    assert_eq!(
        base64url::decode(header).unwrap(),
        br#"{"alg":"HS256","b64":false,"crit":["b64"],"kid":"k1"}"#
    );

    assert_eq!(
        without.as_deref(),
        Ok(concat!(
            "eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19",
            "..A5dxf2s96_n5FLueVuW1Z_vh161FwXZC4YLPff6dmDY",
        ))
    );
}
