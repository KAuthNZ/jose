use crate::jwa::Hs256;

use crate::jwa::Hs384;

use crate::jwa::Hs512;

use super::Key;

use super::KeyErrors;

use super::super::mode::Secret;

use super::super::material::OctKeyErrors;

#[test]
fn an_empty_secret_is_refused_before_its_algorithm_is_asked() {
    assert_eq!(
        Key::<Secret<Hs256>>::from_bytes(&[]).err(),
        Some(KeyErrors::OctKey(OctKeyErrors::Empty))
    );
}

#[test]
fn a_secret_is_at_least_the_output_of_its_hash() {
    assert_eq!(
        Key::<Secret<Hs256>>::from_bytes(&[0x2a; 31]).err(),
        Some(KeyErrors::SecretTooShort)
    );

    assert!(Key::<Secret<Hs256>>::from_bytes(&[0x2a; 32]).is_ok());

    assert_eq!(
        Key::<Secret<Hs384>>::from_bytes(&[0x2a; 47]).err(),
        Some(KeyErrors::SecretTooShort)
    );

    assert!(Key::<Secret<Hs384>>::from_bytes(&[0x2a; 48]).is_ok());

    assert_eq!(
        Key::<Secret<Hs512>>::from_bytes(&[0x2a; 63]).err(),
        Some(KeyErrors::SecretTooShort)
    );

    assert!(Key::<Secret<Hs512>>::from_bytes(&[0x2a; 64]).is_ok());
}

#[test]
fn a_secret_longer_than_its_hash_is_a_key() {
    assert!(Key::<Secret<Hs256>>::from_bytes(&[0x2a; 200]).is_ok());
}
