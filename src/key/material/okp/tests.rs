use ed25519_dalek::SigningKey;

use ed25519_dalek::VerifyingKey;

use crate::base64url;

use super::Ed25519Errors;

use super::Ed25519PublicKey;

use super::Ed25519PrivateKey;

use super::super::public_side::PublicSide;

/// The identity, of order 1: `y = 1`.
const IDENTITY: [u8; 32] = {
    let mut bytes = [0u8; 32];

    bytes[0] = 1;

    bytes
};

/// `(0, -1)`, of order 2: `y = p - 1`, little endian.
const ORDER_2: [u8; 32] = {
    let mut bytes = [0xffu8; 32];

    bytes[0] = 0xec;

    bytes[31] = 0x7f;

    bytes
};

/// `y = p`, which the backend reduces to 0.
const Y_IS_P: [u8; 32] = {
    let mut bytes = [0xffu8; 32];

    bytes[0] = 0xed;

    bytes[31] = 0x7f;

    bytes
};

/// `y = p + 1`, which the backend reduces to 1: the identity, written another way.
const Y_IS_P_PLUS_1: [u8; 32] = {
    let mut bytes = [0xffu8; 32];

    bytes[0] = 0xee;

    bytes[31] = 0x7f;

    bytes
};

/// The public key of RFC 8037 §A.1.
fn x() -> [u8; 32] {
    base64url::decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
        .unwrap()
        .try_into()
        .unwrap()
}

/// Its seed.
fn d() -> [u8; 32] {
    base64url::decode("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn the_key_pair_of_rfc_8037_is_read() {
    let public = Ed25519PublicKey::from_bytes(&x()).unwrap();

    let private = Ed25519PrivateKey::from_bytes(&x(), &d()).unwrap();

    assert_eq!(public.as_bytes(), &x());

    assert_eq!(private.public(), public);
}

#[test]
fn a_key_from_its_seed_is_the_key_read_with_its_public_key() {
    assert_eq!(
        Ed25519PrivateKey::from_seed(&d()).unwrap().public(),
        Ed25519PrivateKey::from_bytes(&x(), &d()).unwrap().public()
    );
}

#[test]
fn a_public_key_that_is_not_a_point_is_refused() {
    // Some y has no x on the curve: the first of them, whatever it is, is refused as such.
    let off_curve = (2u8..=255)
        .map(|y| {
            let mut bytes = [0u8; 32];

            bytes[0] = y;

            bytes
        })
        .find(|bytes| VerifyingKey::from_bytes(bytes).is_err())
        .unwrap();

    assert_eq!(
        Ed25519PublicKey::from_bytes(&off_curve).err(),
        Some(Ed25519Errors::NotOnCurve)
    );
}

#[test]
fn a_public_key_of_small_order_is_refused() {
    // Anyone can sign for it: a signature of it verifies for almost any message.
    for point in [IDENTITY, ORDER_2, [0u8; 32]] {
        assert_eq!(
            Ed25519PublicKey::from_bytes(&point).err(),
            Some(Ed25519Errors::SmallOrder),
            "{point:?}"
        );
    }
}

#[test]
fn a_public_key_of_mixed_order_is_refused() {
    // The key of RFC 8037 plus a point of order 2: on the curve and of large order, but no real
    // signer has it, and verifiers disagree on its signatures.
    let key = VerifyingKey::from_bytes(&x()).unwrap();

    let torsion = VerifyingKey::from_bytes(&ORDER_2).unwrap();

    let mixed = (key.to_edwards() + torsion.to_edwards())
        .compress()
        .to_bytes();

    assert_eq!(
        Ed25519PublicKey::from_bytes(&mixed).err(),
        Some(Ed25519Errors::MixedOrder)
    );
}

#[test]
fn a_public_key_not_canonically_encoded_is_refused() {
    // RFC 8032 §5.1.3: a y of p or above is refused, and the backend would reduce it. The sign
    // of x set on a point whose x is 0 is another encoding of the same point.
    let mut signed_identity = IDENTITY;

    signed_identity[31] |= 0x80;

    for point in [Y_IS_P, Y_IS_P_PLUS_1, signed_identity] {
        assert_eq!(
            Ed25519PublicKey::from_bytes(&point).err(),
            Some(Ed25519Errors::NonCanonical),
            "{point:?}"
        );
    }
}

#[test]
fn a_seed_of_another_key_is_refused() {
    // Signing with one key and publishing another.
    assert_eq!(
        Ed25519PrivateKey::from_bytes(&x(), &[7u8; 32]).err(),
        Some(Ed25519Errors::KeyMismatch)
    );

    // And the other way: the right seed with the public key of another.
    let other_x = SigningKey::from_bytes(&[7u8; 32])
        .verifying_key()
        .to_bytes();

    assert_eq!(
        Ed25519PrivateKey::from_bytes(&other_x, &d()).err(),
        Some(Ed25519Errors::KeyMismatch)
    );
}

#[test]
fn the_public_rules_hold_for_a_private_key() {
    assert_eq!(
        Ed25519PrivateKey::from_bytes(&IDENTITY, &d()).err(),
        Some(Ed25519Errors::SmallOrder)
    );
}
