use crate::jws::Jws;

use crate::key::Key;

use crate::base64url;

use serde_json::Value;

use crate::key::Public;

use crate::jwa::MlDsa44;

use crate::jwa::MlDsa65;

use crate::jwa::MlDsa87;

use ml_dsa::MlDsaParams;

use super::verifier::Verifier;

use ml_dsa::EncodedVerifyingKey;

use crate::key::material::MlDsaPublicKey;

use crate::key::material::MlDsaPrivateKey;

use super::verifier_errors::VerifierErrors;

/// RFC 9964 A.1: for each alg, a key whose seed is 32 zero bytes and a compact JWS it signed.
const RFC_9964_KEYS: &str = include_str!("../../../testdata/akp/rfc9964_ml_dsa_keys.json");

const REFUSED: Result<(), VerifierErrors> = Err(VerifierErrors::InvalidSignature);

/// A member of the key of RFC 9964 A.1 for `alg`, as the RFC prints it.
fn rfc_9964_member(alg: &str, name: &str) -> String {
    let Value::Array(keys) = serde_json::from_str(RFC_9964_KEYS).unwrap() else {
        panic!("not an array");
    };

    let key = keys
        .iter()
        .find(|key| key.get("alg").and_then(Value::as_str) == Some(alg))
        .unwrap();

    key.get(name).and_then(Value::as_str).unwrap().to_owned()
}

fn rfc_9964_public<P>(alg: &str) -> MlDsaPublicKey<P>
where
    P: MlDsaParams,
{
    let public = base64url::decode(&rfc_9964_member(alg, "pub")).unwrap();

    MlDsaPublicKey::from_bytes(<&EncodedVerifyingKey<P>>::try_from(public.as_slice()).unwrap())
}

fn rfc_9964_seed(alg: &str) -> [u8; 32] {
    base64url::decode(&rfc_9964_member(alg, "priv"))
        .unwrap()
        .try_into()
        .unwrap()
}

/// The signing input of the JWS of RFC 9964 A.1 for `alg`, and its signature.
fn rfc_9964_jws(alg: &str) -> (String, Vec<u8>) {
    let jws = rfc_9964_member(alg, "jws");

    let (input, signature) = jws.rsplit_once('.').unwrap();

    (input.to_owned(), base64url::decode(signature).unwrap())
}

fn rfc_9964_ml_dsa_44() -> Key<Public<MlDsa44>> {
    Key::from_held(rfc_9964_public("ML-DSA-44"))
}

fn rfc_9964_ml_dsa_65() -> Key<Public<MlDsa65>> {
    Key::from_held(rfc_9964_public("ML-DSA-65"))
}

fn rfc_9964_ml_dsa_87() -> Key<Public<MlDsa87>> {
    Key::from_held(rfc_9964_public("ML-DSA-87"))
}

/// Read as a compact JWS: its header names `alg`, and a `kid` that is data.
fn verifies_the_jws_of_rfc_9964<V>(key: &V, alg: &str)
where
    V: Verifier,
{
    let jws = rfc_9964_member(alg, "jws");

    assert!(
        Jws::verifier(&jws).compact().unwrap().verify(key).is_ok(),
        "{alg}"
    );
}

#[test]
fn ml_dsa_44_65_and_87_verify_the_jws_of_rfc_9964_appendix_a_1() {
    verifies_the_jws_of_rfc_9964(&rfc_9964_ml_dsa_44(), "ML-DSA-44");

    verifies_the_jws_of_rfc_9964(&rfc_9964_ml_dsa_65(), "ML-DSA-65");

    verifies_the_jws_of_rfc_9964(&rfc_9964_ml_dsa_87(), "ML-DSA-87");
}

/// RFC 9964 §5: the context is empty. The key of A.1 signing its input under another context is
/// refused; under the empty one, it verifies.
#[test]
fn ml_dsa_refuses_a_signature_under_a_context() {
    let (input, _) = rfc_9964_jws("ML-DSA-44");

    let private = MlDsaPrivateKey::<ml_dsa::MlDsa44>::from_seed(&rfc_9964_seed("ML-DSA-44"));

    let key = rfc_9964_ml_dsa_44();

    for (context, expected) in [(&b""[..], Ok(())), (b"JOSE", REFUSED), (&[0u8], REFUSED)] {
        let signature = private
            .expanded_key()
            .sign_deterministic(input.as_bytes(), context)
            .unwrap()
            .encode();

        assert_eq!(
            key.verify(input.as_bytes(), &signature),
            expected,
            "{context:?}"
        );
    }
}
