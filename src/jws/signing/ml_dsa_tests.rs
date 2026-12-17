use crate::key::Key;

use crate::jws::Jws;

use crate::base64url;

use ml_dsa::Signature;

use serde_json::Value;

use crate::jwa::MlDsa44;

use crate::jwa::MlDsa65;

use crate::jwa::MlDsa87;

use crate::key::Private;

use ml_dsa::MlDsaParams;

use ml_dsa::VerifyingKey;

use super::signer::Signer;

use crate::jwk::Publishes;

use crate::jwk::Thumbprint;

use ml_dsa::EncodedSignature;

use ml_dsa::EncodedVerifyingKey;

use crate::key::material::MlDsaPrivateKey;

/// RFC 9964 A.1: for each alg, a key whose seed is 32 zero bytes and a compact JWS it signed.
const RFC_9964_KEYS: &str = include_str!("../../../testdata/akp/rfc9964_ml_dsa_keys.json");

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

fn rfc_9964_seed(alg: &str) -> [u8; 32] {
    base64url::decode(&rfc_9964_member(alg, "priv"))
        .unwrap()
        .try_into()
        .unwrap()
}

/// Its public key as the backend reads it, apart from this crate.
fn rfc_9964_verifying_key<P>(alg: &str) -> VerifyingKey<P>
where
    P: MlDsaParams,
{
    let public = base64url::decode(&rfc_9964_member(alg, "pub")).unwrap();

    VerifyingKey::decode(<&EncodedVerifyingKey<P>>::try_from(public.as_slice()).unwrap())
}

/// Two signatures of the signing input of A.1 by `key`, each as long as JWA says, each verified
/// by the backend under the empty context (RFC 9964 §5), and different: hedged, none can be
/// matched against the one printed.
fn signs_hedged_with_an_empty_context<S, P>(key: &S, public: &VerifyingKey<P>, alg: &str)
where
    S: Signer,
    P: MlDsaParams,
{
    let jws = rfc_9964_member(alg, "jws");

    let (input, _) = jws.rsplit_once('.').unwrap();

    let [first, second] = [(); 2].map(|()| key.sign(input.as_bytes()).unwrap());

    assert_ne!(first, second, "{alg}");

    for signature in [first, second] {
        assert_eq!(Some(signature.len()), key.alg().signature_len(), "{alg}");

        let encoded = <&EncodedSignature<P>>::try_from(signature.as_slice()).unwrap();

        let signature = Signature::decode(encoded).unwrap();

        assert!(
            public.verify_with_context(input.as_bytes(), &[], &signature),
            "{alg}"
        );
    }
}

#[test]
fn ml_dsa_44_65_and_87_sign_hedged_with_an_empty_context() {
    signs_hedged_with_an_empty_context(
        &Key::<Private<MlDsa44>>::from_held(MlDsaPrivateKey::from_seed(&rfc_9964_seed(
            "ML-DSA-44",
        ))),
        &rfc_9964_verifying_key::<ml_dsa::MlDsa44>("ML-DSA-44"),
        "ML-DSA-44",
    );

    signs_hedged_with_an_empty_context(
        &Key::<Private<MlDsa65>>::from_held(MlDsaPrivateKey::from_seed(&rfc_9964_seed(
            "ML-DSA-65",
        ))),
        &rfc_9964_verifying_key::<ml_dsa::MlDsa65>("ML-DSA-65"),
        "ML-DSA-65",
    );

    signs_hedged_with_an_empty_context(
        &Key::<Private<MlDsa87>>::from_held(MlDsaPrivateKey::from_seed(&rfc_9964_seed(
            "ML-DSA-87",
        ))),
        &rfc_9964_verifying_key::<ml_dsa::MlDsa87>("ML-DSA-87"),
        "ML-DSA-87",
    );
}

/// The thumbprint of the `jwk` in the header of a token `key` signs, read back by this crate.
fn embedded<S>(key: &S) -> Option<Thumbprint>
where
    S: Signer + Publishes,
{
    let token = Jws::signer()
        .compact()
        .payload("{}")
        .sign_embedding_jwk(key)
        .unwrap();

    let headers = Jws::verifier(&token).compact().unwrap().headers();

    headers.jwk().map(|jwk| jwk.thumbprint())
}

/// The `jwk` of an AKP key carries its `alg`, without which it is not read and which its thumbprint
/// hashes (RFC 9964 §6), and the largest, ML-DSA-87, still fits the header this crate reads: each
/// is read back as the public key that signed.
#[test]
fn ml_dsa_44_65_and_87_embed_the_jwk_of_the_key_that_signs() {
    let ml_dsa_44 =
        Key::<Private<MlDsa44>>::from_held(MlDsaPrivateKey::from_seed(&rfc_9964_seed("ML-DSA-44")));

    let ml_dsa_65 =
        Key::<Private<MlDsa65>>::from_held(MlDsaPrivateKey::from_seed(&rfc_9964_seed("ML-DSA-65")));

    let ml_dsa_87 =
        Key::<Private<MlDsa87>>::from_held(MlDsaPrivateKey::from_seed(&rfc_9964_seed("ML-DSA-87")));

    assert_eq!(embedded(&ml_dsa_44), Some(Thumbprint::of(&ml_dsa_44)));

    assert_eq!(embedded(&ml_dsa_65), Some(Thumbprint::of(&ml_dsa_65)));

    assert_eq!(embedded(&ml_dsa_87), Some(Thumbprint::of(&ml_dsa_87)));
}
