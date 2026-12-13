use base64ct::Base64;

use base64ct::Encoding;

use serde_json::Map;

use serde_json::json;

use serde_json::Value;

use crate::jwk::Jwk;

use crate::key::Public;

use crate::jwa::Rs256;

use crate::jwk::JwkSet;

use crate::jwk::JwkErrors;

use super::CertificateErrors;

use super::CertificateChain;

/// RFC 7517 Appendix B: an RSA public key with its certificate in `x5c`.
const APPENDIX_B: &str = include_str!("../../../testdata/x509/rfc7517_appendix_b.json");

const RSA_RFC_KEYS: &str = include_str!("../../../testdata/rsa/rfc_private_keys.json");

fn appendix_b() -> Map<String, Value> {
    serde_json::from_str(APPENDIX_B).unwrap()
}

/// The certificate of Appendix B, as the base64 it came in.
fn certificate_text() -> String {
    appendix_b()
        .get("x5c")
        .and_then(Value::as_array)
        .and_then(|x5c| x5c.first())
        .and_then(Value::as_str)
        .unwrap()
        .to_owned()
}

/// The certificate of Appendix B, as its DER.
fn certificate() -> Vec<u8> {
    Base64::decode_vec(&certificate_text()).unwrap()
}

/// Appendix B with its `x5c` replaced.
fn with_x5c(x5c: Value) -> Map<String, Value> {
    let mut jwk = appendix_b();

    jwk.insert("x5c".to_owned(), x5c);

    jwk
}

/// The RSA key of an RFC that is not the one of Appendix B, with `members` of it.
fn another_rsa_key(members: &[&str]) -> Map<String, Value> {
    let keys: Vec<Map<String, Value>> = serde_json::from_str(RSA_RFC_KEYS).unwrap();

    let key = keys.first().unwrap();

    let mut jwk = Map::from_iter([("kty".to_owned(), json!("RSA"))]);

    for name in members {
        jwk.insert((*name).to_owned(), key.get(*name).unwrap().clone());
    }

    jwk
}

fn read(jwk: &Map<String, Value>) -> Result<Jwk<Public>, JwkErrors> {
    Jwk::read_public(Value::Object(jwk.clone()).to_string().as_bytes())
}

fn refused(jwk: &Map<String, Value>) -> JwkErrors {
    read(jwk).unwrap_err()
}

/// RFC 7517 Appendix B: the certificate is read as its DER, its key the key of the JWK, and it
/// stays with the key once bound.
#[test]
fn the_certificate_of_rfc_7517_appendix_b_carries_its_key() {
    let jwk = Jwk::read_public(APPENDIX_B.as_bytes()).unwrap();

    let certificates = jwk.certificates().unwrap();

    assert_eq!(certificates.first(), certificate().as_slice());

    assert_eq!(certificates.iter().count(), 1);

    assert_eq!(
        jwk.bind::<Rs256>()
            .unwrap()
            .certificates()
            .map(CertificateChain::first),
        Some(certificate().as_slice())
    );
}

/// RFC 7517 §4.7: the key in the first certificate MUST match the public key of the JWK.
#[test]
fn a_certificate_of_another_key_is_refused() {
    let mut jwk = another_rsa_key(&["n", "e"]);

    jwk.insert("x5c".to_owned(), json!([certificate_text()]));

    assert_eq!(
        refused(&jwk),
        JwkErrors::Certificate(CertificateErrors::KeyMismatch)
    );
}

/// RFC 7517 §4.7: base64 of RFC 4648 §4 with its padding, not base64url, said by its index.
#[test]
fn x5c_is_base64_not_base64url() {
    let text = certificate_text();

    for x5c in [
        json!([text.replace('+', "-").replace('/', "_")]),
        json!([text.trim_end_matches('=')]),
        json!([text, "not base64"]),
    ] {
        let index = usize::from(x5c.as_array().is_some_and(|x5c| x5c.len() == 2));

        assert_eq!(
            refused(&with_x5c(x5c)),
            JwkErrors::Certificate(CertificateErrors::NotBase64 { index })
        );
    }
}

/// Each certificate is one X.509 certificate in strict DER, and nothing after it.
#[test]
fn each_certificate_is_one_certificate_in_strict_der() {
    let mut trailed = certificate();

    trailed.push(0);

    for (x5c, index) in [
        (json!([Base64::encode_string(&trailed)]), 0),
        (
            json!([certificate_text(), Base64::encode_string(b"no certificate")]),
            1,
        ),
    ] {
        assert_eq!(
            refused(&with_x5c(x5c)),
            JwkErrors::Certificate(CertificateErrors::NotACertificate { index })
        );
    }
}

#[test]
fn an_empty_x5c_has_no_certificate_to_carry_the_key() {
    assert_eq!(
        refused(&with_x5c(json!([]))),
        JwkErrors::Certificate(CertificateErrors::Empty)
    );
}

/// A symmetric key has no public key for a certificate to carry.
#[test]
fn a_secret_key_takes_no_certificate() {
    let secret = json!({
        "kty": "oct",
        "k": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        "x5c": [certificate_text()],
    });

    assert_eq!(
        Jwk::read_secret(secret.to_string().as_bytes()).err(),
        Some(JwkErrors::Certificate(CertificateErrors::SecretKey))
    );
}

/// What is not compared is dropped unread: `x5u` and `x5t`, which a certificate it is not given
/// can't be checked against, and the `x5c` of a private key, which is never asked for one.
#[test]
fn what_is_not_compared_is_dropped_unread() {
    let mut public = appendix_b();

    public.insert("x5u".to_owned(), json!("https://example.com/chain"));

    public.insert("x5t".to_owned(), json!("not even base64url"));

    assert!(read(&public).unwrap().certificates().is_some());

    let mut private = another_rsa_key(&["n", "e", "d", "p", "q", "dp", "dq", "qi"]);

    private.insert("x5c".to_owned(), json!([certificate_text()]));

    assert!(Jwk::read_private(Value::Object(private).to_string().as_bytes()).is_ok());
}

/// Each key of a set is read as one JWK is: its certificates with it.
#[test]
fn a_set_keeps_the_certificates_of_each_key() {
    let set = JwkSet::read_public(format!(r#"{{"keys":[{APPENDIX_B}]}}"#).as_bytes()).unwrap();

    assert_eq!(
        set.get(Some("1b94c"))
            .unwrap()
            .certificates()
            .map(|certificates| certificates.first().to_vec()),
        Some(certificate())
    );
}
