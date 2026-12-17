use std::marker::PhantomData;

use crate::key::Key;

use crate::jws::Jws;

use crate::jwk::Jwk;

use crate::base64url;

use crate::jwa::Es256;

use crate::jwa::Hs256;

use crate::jwa::Ps256;

use crate::jwa::Rs256;

use crate::jws::Signer;

use crate::jwa::Ed25519;

use crate::key::Private;

use crate::jwk::KidErrors;

use crate::jws::SignerErrors;

use crate::jws::SigningErrors;

use crate::header::ProtectedHeader;

use crate::header::ExtraParamErrors;

use crate::jwa::SigningAlgorithm;

use crate::jwa::TypedSigningAlgorithm;

use crate::jws::signing::tests::ed25519;

use crate::jws::signing::tests::rfc_7515_a_1;

use crate::jws::signing::tests::rfc_7515_a_2;

use super::CompactSigning;

/// A signer of `A` that gives `signature`, whatever it is asked to sign.
struct Returns<A> {
    signature: Result<Vec<u8>, SignerErrors>,

    alg: PhantomData<A>,
}

impl<A> Returns<A> {
    fn new(signature: Result<Vec<u8>, SignerErrors>) -> Self {
        Self {
            signature,
            alg: PhantomData,
        }
    }
}

impl<A> Signer for Returns<A>
where
    A: TypedSigningAlgorithm,
{
    fn alg(&self) -> SigningAlgorithm {
        A::ALG
    }

    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        self.signature.clone()
    }
}

/// An HS256 signer of yours whose key answers `kid`, whatever it is.
struct NamesKid(&'static str);

impl Signer for NamesKid {
    fn alg(&self) -> SigningAlgorithm {
        Hs256::ALG
    }

    fn kid(&self) -> Option<&str> {
        Some(self.0)
    }

    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        Ok(vec![0; 32])
    }
}

fn signed_with<A>(signature: Vec<u8>) -> Result<String, SigningErrors>
where
    A: TypedSigningAlgorithm,
{
    CompactSigning::new(ProtectedHeader::default(), b"{}".to_vec())
        .sign(&Returns::<A>::new(Ok(signature)))
}

/// The header of `token`, decoded.
fn signed_header(token: &str) -> String {
    let (header, _) = token.split_once('.').unwrap();

    String::from_utf8(base64url::decode(header).unwrap()).unwrap()
}

/// The control example of RFC 7797: only `alg` in the header, and the payload `$.02`.
#[test]
fn hs256_signs_the_compact_jws_of_rfc_7797_section_4_1() {
    let token =
        CompactSigning::new(ProtectedHeader::default(), vec![36, 46, 48, 50]).sign(&rfc_7515_a_1());

    assert_eq!(
        token.as_deref(),
        Ok("eyJhbGciOiJIUzI1NiJ9.JC4wMg.5mvfOroL-g7HyqJoozehmsaqmvTYGEq5jTI1gVvoEoQ")
    );
}

/// The whole token: the header of A.2 is only `{"alg":"RS256"}`, and PKCS#1 v1.5 has no
/// randomness in what it signs.
#[test]
fn rs256_signs_the_compact_jws_of_rfc_7515_appendix_a_2() {
    let payload = base64url::decode(
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
    )
    .unwrap();

    let key: Key<Private<Rs256>> = Key::from_held(rfc_7515_a_2());

    let token = CompactSigning::new(ProtectedHeader::default(), payload).sign(&key);

    assert_eq!(
        token.as_deref(),
        Ok(concat!(
            "eyJhbGciOiJSUzI1NiJ9",
            ".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
            ".cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw",
        ))
    );
}

/// Each name as RFC 7515 §4.1 registers it, `x5c` in standard base64 (§4.1.6) and the
/// thumbprints in base64url (§4.1.7, §4.1.8), `crit` an array, the members in the order of their
/// names.
#[test]
fn every_parameter_of_the_header_is_written_by_its_registered_name() {
    let header = ProtectedHeader {
        typ: Some("at+jwt"),
        cty: Some("JWT"),
        kid: Some("k1".to_owned()),
        jku: Some("https://example.com/jwks".to_owned()),
        x5u: Some("https://example.com/cert".to_owned()),
        x5c: Some(vec![vec![0xfb, 0xff]]),
        x5t: Some([0xfb; 20]),
        x5t_s256: Some([0xfb; 32]),
        crit: vec!["policy"],
        extra: vec![
            ("tenant", "acme".to_owned()),
            ("policy", "strict".to_owned()),
        ],
    };

    let token = CompactSigning::new(header, b"{}".to_vec())
        .sign(&rfc_7515_a_1())
        .unwrap();

    assert_eq!(
        signed_header(&token),
        concat!(
            r#"{"alg":"HS256","crit":["policy"],"cty":"JWT","jku":"https://example.com/jwks","#,
            r#""kid":"k1","policy":"strict","tenant":"acme","typ":"at+jwt","x5c":["+/8="],"#,
            r#""x5t":"-_v7-_v7-_v7-_v7-_v7-_v7-_s","#,
            r#""x5t#S256":"-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s","#,
            r#""x5u":"https://example.com/cert"}"#,
        )
    );
}

/// RFC 7515 §4.1.3: the public key of the one that signs, under its registered name, its members
/// in the order of their names and none of the private key. The token verifies with the key it
/// carries. The key of RFC 8037 A.1, whose public key is the one of A.2.
#[test]
fn the_jwk_written_is_the_public_key_that_signs() {
    let key = ed25519(&base64url::decode("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A").unwrap());

    let token = Jws::signer()
        .compact()
        .payload("{}")
        .sign_embedding_jwk(&key)
        .unwrap();

    assert_eq!(
        signed_header(&token),
        concat!(
            r#"{"alg":"Ed25519","jwk":{"crv":"Ed25519","kty":"OKP","#,
            r#""x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}}"#,
        )
    );

    let headers = Jws::verifier(&token).compact().unwrap().headers();

    let jwk = headers.jwk().cloned().unwrap().bind::<Ed25519>().unwrap();

    assert!(headers.verify(jwk.key()).is_ok());
}

/// Checked before the key is asked: the signer here would fail, and it is never reached.
#[test]
fn a_refused_header_is_never_signed() {
    let header = ProtectedHeader {
        extra: vec![("tenant", "a".to_owned()), ("tenant", "b".to_owned())],
        ..ProtectedHeader::default()
    };

    let signed = CompactSigning::new(header, b"{}".to_vec())
        .sign(&Returns::<Hs256>::new(Err(SignerErrors::Backend)));

    assert_eq!(
        signed,
        Err(SigningErrors::ExtraParam(ExtraParamErrors::Duplicate(
            "tenant"
        )))
    );
}

#[test]
fn an_empty_payload_is_refused_before_it_is_signed() {
    let signed = CompactSigning::new(ProtectedHeader::default(), Vec::new())
        .sign(&Returns::<Hs256>::new(Err(SignerErrors::Backend)));

    assert_eq!(signed, Err(SigningErrors::EmptyPayload));
}

/// What an open signer could give by mistake: an HMAC cut short or too long, an ECDSA signature
/// in DER instead of R‖S (RFC 7518 §3.4), an Ed25519 one a byte short, an empty RSA one.
#[test]
fn a_signature_its_alg_can_not_have_is_refused() {
    let refused = Err(SigningErrors::SignatureLength);

    assert_eq!(signed_with::<Hs256>(vec![0; 31]), refused);

    assert_eq!(signed_with::<Hs256>(vec![0; 33]), refused);

    assert_eq!(signed_with::<Es256>(vec![0; 72]), refused);

    assert_eq!(signed_with::<Ed25519>(vec![0; 63]), refused);

    assert_eq!(signed_with::<Ps256>(Vec::new()), refused);
}

/// The header made by `headers()` is the one signed; without it, only `alg`.
#[test]
fn the_header_built_is_the_one_signed() {
    let key = rfc_7515_a_1();

    let with_headers = Jws::signer()
        .compact()
        .headers()
        .kid("k1")
        .critical_param("policy", "strict")
        .payload("{}")
        .sign(&key)
        .unwrap();

    let without = Jws::signer().compact().payload("{}").sign(&key).unwrap();

    assert_eq!(
        signed_header(&with_headers),
        r#"{"alg":"HS256","crit":["policy"],"kid":"k1","policy":"strict"}"#
    );

    assert_eq!(signed_header(&without), r#"{"alg":"HS256"}"#);
}

/// The `kid` of the header: the one given by hand, or else the one of the key that signs (RFC 7515
/// §4.1.4, RFC 7517 §4.5), or none when neither names one.
#[test]
fn the_kid_written_is_the_one_given_or_else_the_one_of_the_key() {
    let secret = |kid: &str| {
        let jwk =
            format!(r#"{{"kty":"oct",{kid}"k":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}}"#);

        Jwk::read_secret(jwk.as_bytes())
            .unwrap()
            .bind_expected(SigningAlgorithm::Hs256)
            .unwrap()
    };

    let named = secret(r#""kid":"2026-12","#);

    let by_key = Jws::signer().compact().payload("{}").sign(&named).unwrap();

    let by_hand = Jws::signer()
        .compact()
        .headers()
        .kid("by-hand")
        .payload("{}")
        .sign(&named)
        .unwrap();

    let by_none = Jws::signer()
        .compact()
        .payload("{}")
        .sign(&secret(""))
        .unwrap();

    assert_eq!(signed_header(&by_key), r#"{"alg":"HS256","kid":"2026-12"}"#);

    assert_eq!(
        signed_header(&by_hand),
        r#"{"alg":"HS256","kid":"by-hand"}"#
    );

    assert_eq!(signed_header(&by_none), r#"{"alg":"HS256"}"#);
}

/// A JWK bound by its type signs with its `kid`, alone or embedding its public key: the key
/// `key()` hands over has none.
#[test]
fn a_jwk_bound_by_its_type_signs_with_its_kid() {
    // RFC 8037 A.1, with a kid.
    let private = Jwk::read_private(
        concat!(
            r#"{"kty":"OKP","crv":"Ed25519","kid":"2026-12","#,
            r#""x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","#,
            r#""d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#,
        )
        .as_bytes(),
    )
    .unwrap()
    .bind::<Ed25519>()
    .unwrap();

    let secret = Jwk::read_secret(
        br#"{"kty":"oct","kid":"2026-11","k":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}"#,
    )
    .unwrap()
    .bind::<Hs256>()
    .unwrap();

    let by_private = Jws::signer()
        .compact()
        .payload("{}")
        .sign(&private)
        .unwrap();

    let embedding = Jws::signer()
        .compact()
        .payload("{}")
        .sign_embedding_jwk(&private)
        .unwrap();

    let by_secret = Jws::signer().compact().payload("{}").sign(&secret).unwrap();

    assert_eq!(
        signed_header(&by_private),
        r#"{"alg":"Ed25519","kid":"2026-12"}"#
    );

    assert_eq!(
        signed_header(&embedding),
        concat!(
            r#"{"alg":"Ed25519","jwk":{"crv":"Ed25519","kty":"OKP","#,
            r#""x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},"kid":"2026-12"}"#,
        )
    );

    assert_eq!(
        signed_header(&by_secret),
        r#"{"alg":"HS256","kid":"2026-11"}"#
    );
}

/// A signer of yours answers any `kid`: one the reader of this crate would refuse is never signed,
/// as one given by hand never is.
#[test]
fn a_kid_of_the_key_the_reader_refuses_is_never_signed() {
    for (kid, refused) in [
        ("", KidErrors::Empty),
        (" k", KidErrors::SpaceAtEdge),
        ("a\nb", KidErrors::NotPrintableAscii),
    ] {
        let signed =
            CompactSigning::new(ProtectedHeader::default(), b"{}".to_vec()).sign(&NamesKid(kid));

        assert_eq!(signed, Err(SigningErrors::Kid(refused)), "{kid:?}");
    }
}
