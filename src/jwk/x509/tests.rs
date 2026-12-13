use base64ct::Base64;

use base64ct::Encoding;

use serde_json::Map;

use serde_json::json;

use serde_json::Value;

use x509_cert::der::Any;

use x509_cert::der::asn1::BitString;

use x509_cert::der::oid::ObjectIdentifier;

use x509_cert::spki::AlgorithmIdentifierOwned;

use x509_cert::spki::SubjectPublicKeyInfoOwned;

use x509_cert::der::oid::db::rfc8410::ID_ED_25519;

use x509_cert::der::oid::db::rfc5912::SECP_224_R_1;

use x509_cert::der::oid::db::rfc5912::SECP_256_R_1;

use x509_cert::der::oid::db::rfc5912::RSA_ENCRYPTION;

use x509_cert::der::oid::db::rfc5912::ID_EC_PUBLIC_KEY;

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

/// Certificates of keys of RFCs, self-signed with OpenSSL as the `README.md` beside them says.
const SELF_SIGNED: &str = include_str!("../../../testdata/x509/self_signed.json");

/// RFC 8410 §10.2: a certificate of an X25519 key.
const RFC_8410_X25519: &str = include_str!("../../../testdata/x509/rfc8410_x25519.json");

/// RFC 9881 C.3, each certificate with the key of C.2 as an AKP JWK.
#[cfg(feature = "ml-dsa")]
const RFC_9881_ML_DSA: &str = include_str!("../../../testdata/x509/rfc9881_ml_dsa.json");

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

/// The JWK of the entry of `file` whose source is `source`.
fn vector(file: &str, source: &str) -> Map<String, Value> {
    let entries: Vec<Map<String, Value>> = serde_json::from_str(file).unwrap();

    entries
        .into_iter()
        .find(|entry| entry.get("source").and_then(Value::as_str) == Some(source))
        .and_then(|entry| entry.get("jwk").and_then(Value::as_object).cloned())
        .unwrap()
}

/// The first certificate of a JWK, as its DER.
fn first_der(jwk: &Map<String, Value>) -> Vec<u8> {
    jwk.get("x5c")
        .and_then(Value::as_array)
        .and_then(|x5c| x5c.first())
        .and_then(Value::as_str)
        .map(|text| Base64::decode_vec(text).unwrap())
        .unwrap()
}

/// A key as a certificate carries it, every bit of it used.
fn spki(oid: ObjectIdentifier, parameters: Option<Any>, key: &[u8]) -> SubjectPublicKeyInfoOwned {
    SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned { oid, parameters },
        subject_public_key: BitString::new(0, key).unwrap(),
    }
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

/// RFC 7517 §4.7 for each family but RSA: EC on each curve, `x` and `y` the size of its field
/// (the `x` of RFC 7520 §3.2 starts with a zero byte), and Ed25519.
#[test]
fn the_certificates_of_ec_and_okp_keys_carry_them() {
    for source in [
        "RFC 7515 A.3.1, P-256, its certificate",
        "RFC 7520 5.4.1, P-384, its certificate",
        "RFC 7520 3.2, P-521, its certificate",
        "RFC 8032 7.1 TEST 1, its certificate",
    ] {
        let jwk = vector(SELF_SIGNED, source);

        assert_eq!(
            read(&jwk)
                .unwrap()
                .certificates()
                .map(|certificates| certificates.first().to_vec()),
            Some(first_der(&jwk)),
            "{source}"
        );
    }
}

/// RFC 9881 C.3: each certificate carries the key of C.2, and its OID the `alg` the AKP JWK
/// declares, which is part of the key (RFC 9964 §6).
#[cfg(feature = "ml-dsa")]
#[test]
fn the_certificates_of_rfc_9881_carry_their_ml_dsa_keys() {
    for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
        let jwk = vector(RFC_9881_ML_DSA, &format!("RFC 9881 C.2 and C.3, {alg}"));

        assert_eq!(
            read(&jwk)
                .unwrap()
                .certificates()
                .map(|certificates| certificates.first().to_vec()),
            Some(first_der(&jwk)),
            "{alg}"
        );
    }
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

/// What no JWK here is compared with: an RSASSA-PSS key, though the very key of the RSA JWK; an
/// X25519 key (RFC 8410 §10.2); an EC point compressed (RFC 5480 §2.2), though the point of the
/// JWK; and a curve no EC JWK here is read on.
#[test]
fn a_key_no_jwk_here_is_compared_with_is_unsupported() {
    let x25519: Map<String, Value> = serde_json::from_str(RFC_8410_X25519).unwrap();

    for jwk in [
        vector(
            SELF_SIGNED,
            "RFC 7515 A.2, its certificate as an RSASSA-PSS key",
        ),
        vector(
            SELF_SIGNED,
            "RFC 7515 A.3.1, P-256, its certificate with the point compressed",
        ),
        with_x5c(x25519.get("x5c").unwrap().clone()),
    ] {
        assert_eq!(
            refused(&jwk),
            JwkErrors::Certificate(CertificateErrors::UnsupportedKey)
        );
    }

    let p224 = spki(
        ID_EC_PUBLIC_KEY,
        Some(Any::encode_from(&SECP_224_R_1).unwrap()),
        &[[0x04].as_slice(), &[1; 56]].concat(),
    );

    assert_eq!(
        CertificateChain::key_members(&p224),
        Err(CertificateErrors::UnsupportedKey)
    );
}

/// A key unlike what its algorithm says is malformed: rsaEncryption with NULL parameters (RFC 3279
/// §2.3.1) and nothing after its `RSAPublicKey`; id-ecPublicKey with a named curve (RFC 5480
/// §2.1.1), its point led by `04`, `02` or `03` (§2.2) and of the size of its field; Ed25519 with
/// no parameters (RFC 8410 §3) and its 32 bytes; and any key in whole bytes.
#[test]
fn a_key_unlike_what_its_algorithm_says_is_malformed() {
    // SEQUENCE { INTEGER 5, INTEGER 3 }
    let rsa = [0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x03];

    let p256 = || Some(Any::encode_from(&SECP_256_R_1).unwrap());

    let point = |first: u8, len: usize| [[first].as_slice(), &vec![1; len]].concat();

    for (case, spki) in [
        (
            "rsaEncryption without NULL",
            spki(RSA_ENCRYPTION, None, &rsa),
        ),
        (
            "a byte after the RSAPublicKey",
            spki(
                RSA_ENCRYPTION,
                Some(Any::null()),
                &[&rsa[..], &[0]].concat(),
            ),
        ),
        (
            "no named curve",
            spki(ID_EC_PUBLIC_KEY, Some(Any::null()), &point(0x04, 64)),
        ),
        (
            "a point led by 05",
            spki(ID_EC_PUBLIC_KEY, p256(), &point(0x05, 64)),
        ),
        (
            "a point a byte short",
            spki(ID_EC_PUBLIC_KEY, p256(), &point(0x04, 63)),
        ),
        (
            "Ed25519 with NULL",
            spki(ID_ED_25519, Some(Any::null()), &[2; 32]),
        ),
        ("Ed25519 of 31 bytes", spki(ID_ED_25519, None, &[2; 31])),
        (
            "a bit unused",
            SubjectPublicKeyInfoOwned {
                subject_public_key: BitString::new(1, [2; 32]).unwrap(),
                ..spki(ID_ED_25519, None, &[2; 32])
            },
        ),
    ] {
        assert_eq!(
            CertificateChain::key_members(&spki),
            Err(CertificateErrors::MalformedKey),
            "{case}"
        );
    }
}

/// RFC 7517 §4.9: `x5t#S256` is the base64url of the SHA-256 of the DER of a certificate, beside
/// an `x5c` of its first one: the one of a certificate after it is refused. The thumbprint of
/// Appendix B was computed with OpenSSL.
#[test]
fn x5t_s256_is_the_thumbprint_of_the_first_certificate() {
    const APPENDIX_B_THUMBPRINT: &str = "pJm2BBpkB8y7tCqrWM0X37WOmQTO8zQw-VpxVgBb21I";

    let mut jwk = appendix_b();

    jwk.insert("x5t#S256".to_owned(), json!(APPENDIX_B_THUMBPRINT));

    assert!(read(&jwk).unwrap().certificates().is_some());

    let mut p256 = vector(SELF_SIGNED, "RFC 7515 A.3.1, P-256, its certificate");

    let p256_certificate = Base64::encode_string(&first_der(&p256));

    p256.insert(
        "x5c".to_owned(),
        json!([p256_certificate, certificate_text()]),
    );

    p256.insert("x5t#S256".to_owned(), json!(APPENDIX_B_THUMBPRINT));

    assert_eq!(
        refused(&p256),
        JwkErrors::Certificate(CertificateErrors::ThumbprintMismatch)
    );

    for x5t_s256 in [
        format!("{APPENDIX_B_THUMBPRINT}="),
        APPENDIX_B_THUMBPRINT.replace('-', "+"),
    ] {
        jwk.insert("x5t#S256".to_owned(), json!(x5t_s256));

        assert_eq!(
            refused(&jwk),
            JwkErrors::Certificate(CertificateErrors::ThumbprintNotBase64url)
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
/// can't be checked against, an `x5t#S256` with no `x5c` to be the hash of, and the `x5c` of a
/// private key, which is never asked for one.
#[test]
fn what_is_not_compared_is_dropped_unread() {
    let mut public = appendix_b();

    public.insert("x5u".to_owned(), json!("https://example.com/chain"));

    public.insert("x5t".to_owned(), json!("not even base64url"));

    assert!(read(&public).unwrap().certificates().is_some());

    let mut alone = another_rsa_key(&["n", "e"]);

    alone.insert("x5t#S256".to_owned(), json!("not even base64url"));

    assert!(read(&alone).unwrap().certificates().is_none());

    let mut private = another_rsa_key(&["n", "e", "d", "p", "q", "dp", "dq", "qi"]);

    private.insert("x5c".to_owned(), json!([certificate_text()]));

    private.insert("x5t#S256".to_owned(), json!("not even base64url"));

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
