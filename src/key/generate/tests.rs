use crate::jwa::Es256;

use crate::jwa::Es384;

use crate::jwa::Es512;

use crate::jwa::Hs256;

use crate::jwa::Hs384;

use crate::jwa::Hs512;

use crate::jwa::Rs256;

use crate::jwa::Ed25519;

#[cfg(feature = "ml-dsa")]
use crate::jwa::MlDsa44;

#[cfg(feature = "ml-dsa")]
use crate::jwa::MlDsa65;

#[cfg(feature = "ml-dsa")]
use crate::jwa::MlDsa87;

use super::super::Key;

use super::super::Secret;

use super::super::Private;

use super::super::RsaModulus;

use crate::jwa::TypedSigningAlgorithm;

#[test]
fn two_generated_keys_are_two_keys() {
    let first = Key::<Private<Ed25519>>::generate().unwrap();

    let second = Key::<Private<Ed25519>>::generate().unwrap();

    assert_ne!(first.public(), second.public());
}

#[test]
fn a_generated_ec_key_of_each_curve_is_two_keys_too() {
    assert_ne!(
        Key::<Private<Es256>>::generate().unwrap().public(),
        Key::<Private<Es256>>::generate().unwrap().public()
    );

    assert_ne!(
        Key::<Private<Es384>>::generate().unwrap().public(),
        Key::<Private<Es384>>::generate().unwrap().public()
    );

    assert_ne!(
        Key::<Private<Es512>>::generate().unwrap().public(),
        Key::<Private<Es512>>::generate().unwrap().public()
    );
}

#[cfg(feature = "ml-dsa")]
#[test]
fn a_generated_ml_dsa_key_of_each_set_is_two_keys_too() {
    assert_ne!(
        Key::<Private<MlDsa44>>::generate().unwrap().public(),
        Key::<Private<MlDsa44>>::generate().unwrap().public()
    );

    assert_ne!(
        Key::<Private<MlDsa65>>::generate().unwrap().public(),
        Key::<Private<MlDsa65>>::generate().unwrap().public()
    );

    assert_ne!(
        Key::<Private<MlDsa87>>::generate().unwrap().public(),
        Key::<Private<MlDsa87>>::generate().unwrap().public()
    );
}

#[test]
fn a_generated_secret_is_as_long_as_its_algorithm_asks() {
    let hs256 = Key::<Secret<Hs256>>::generate().unwrap();

    let hs384 = Key::<Secret<Hs384>>::generate().unwrap();

    let hs512 = Key::<Secret<Hs512>>::generate().unwrap();

    assert_eq!(Some(hs256.held().len()), Hs256::ALG.min_secret_len());

    assert_eq!(Some(hs384.held().len()), Hs384::ALG.min_secret_len());

    assert_eq!(Some(hs512.held().len()), Hs512::ALG.min_secret_len());
}

#[test]
fn two_generated_secrets_are_two_secrets() {
    let first = Key::<Secret<Hs256>>::generate().unwrap();

    let second = Key::<Secret<Hs256>>::generate().unwrap();

    assert_ne!(first.held().secret(), second.held().secret());
}

#[test]
fn a_generated_rsa_key_is_of_its_size() {
    let key = Key::<Private<Rs256>>::generate_rsa(RsaModulus::Bits2048).unwrap();

    assert_eq!(key.public().held().n().len() * 8, 2048);
}
