use zeroize::Zeroizing;

use super::OctKeyErrors;

use super::OctSecretKey;

use super::super::duplicate::Duplicate;

fn secret(bytes: &[u8]) -> Result<OctSecretKey, OctKeyErrors> {
    OctSecretKey::from_bytes(Zeroizing::new(bytes.to_vec()))
}

#[test]
fn the_secret_is_the_bytes_it_came_with() {
    let key = secret(&[1, 2, 3]).unwrap();

    assert_eq!(key.secret(), [1, 2, 3]);

    assert_eq!(key.len(), 3);

    assert_eq!(key.duplicate().secret(), [1, 2, 3]);
}

#[test]
fn an_empty_secret_is_no_key() {
    assert_eq!(secret(&[]).err(), Some(OctKeyErrors::Empty));
}

#[test]
fn any_bytes_are_a_key_whatever_their_length() {
    // How long a key must be is a rule of each algorithm, judged with it.
    for bytes in [&[0u8][..], &[1, 2, 3], &[0u8; 32]] {
        assert!(secret(bytes).is_ok(), "{bytes:?}");
    }
}
