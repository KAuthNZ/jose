use sha2::Sha512;

use super::base64url;

use std::error::Error;

use sha2::Digest as _;

use crypto_bigint::U512;

use super::support::Mode;

use super::support::unhex;

use crypto_bigint::NonZero;

use super::support::ed25519;

use ed25519_dalek::Signature;

use ed25519_dalek::SigningKey;

use std::collections::HashSet;

use ed25519_dalek::VerifyingKey;

use ed25519_dalek::Verifier as _;

use super::support::RFC_8037_A_1_SEED;

/// `L`, the order of the group (RFC 8032 §5.1), as wide as the hashes reduced by it.
const ORDER: NonZero<U512> = NonZero::<U512>::new_unwrap(U512::from_be_hex(
    "00000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
));

/// The eight points of small order, each in its only canonical encoding: the identity, the point
/// of order 2, the two of order 4 and the four of order 8.
const SMALL_ORDER: [&str; 8] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
];

/// The seed of the key of RFC 8037 A.1, as its 32 bytes.
fn seed() -> Result<[u8; 32], Box<dyn Error>> {
    Ok(base64url::decode(RFC_8037_A_1_SEED)?
        .try_into()
        .map_err(|_| "a seed of 32 bytes")?)
}

/// The public key of RFC 8037 A.1, as the backend holds it.
fn rfc_8037_a_1() -> Result<VerifyingKey, Box<dyn Error>> {
    Ok(SigningKey::from_bytes(&seed()?).verifying_key())
}

/// What the holder of the key of RFC 8037 A.1 can sign for `input` with `point` as `R`: `r = 0`
/// in place of a nonce, so `S = k·a` and `[S]B = [k]A`.
fn signed_with_r(point: &[u8; 32], input: &[u8]) -> Result<[u8; 64], Box<dyn Error>> {
    // The secret scalar, the first half of the hash of the seed, clamped (RFC 8032 §5.1.5).
    let mut a = *Sha512::digest(seed()?)
        .as_slice()
        .first_chunk::<32>()
        .ok_or("a hash of 64 bytes")?;

    a[0] &= 248;

    a[31] &= 127;

    a[31] |= 64;

    let k = Sha512::new()
        .chain_update(point)
        .chain_update(rfc_8037_a_1()?.as_bytes())
        .chain_update(input)
        .finalize();

    let s = U512::from_le_slice(k.as_slice())
        .rem(&ORDER)
        .wrapping_mul(&U512::from_le_slice(&[a, [0; 32]].concat()))
        .rem(&ORDER)
        .to_le_bytes();

    let s = s
        .as_ref()
        .first_chunk::<32>()
        .ok_or("a scalar of 64 bytes")?;

    Ok([point.as_slice(), s]
        .concat()
        .try_into()
        .map_err(|_| "a signature of 64 bytes")?)
}

/// A strict verifier refuses an `R` of small order, which only the holder of the key can sign
/// with. With the identity, `[S]B = R + [k]A` holds as RFC 8032 §5.1.7 writes it, and a verifier
/// that is not strict takes it; with each of the other seven, `[8][S]B = [8]R + [8][k]A` holds,
/// the equation with the cofactor that §5.1.7 also allows. Two verifiers of the same key would
/// disagree on the same token.
#[test]
fn an_r_of_small_order_is_refused_though_its_equation_holds() -> Result<(), Box<dyn Error>> {
    let key = ed25519()?;

    let token = Mode::Compact.sign(&key)?;

    let (input, _) = token.rsplit_once('.').ok_or("a compact JWS")?;

    let identity: [u8; 32] = unhex(SMALL_ORDER[0])?
        .try_into()
        .map_err(|_| "a point of 32 bytes")?;

    let lenient = signed_with_r(&identity, input.as_bytes())?;

    assert!(
        rfc_8037_a_1()?
            .verify(input.as_bytes(), &Signature::from_bytes(&lenient))
            .is_ok()
    );

    assert_eq!(SMALL_ORDER.iter().collect::<HashSet<_>>().len(), 8);

    for hex in SMALL_ORDER {
        let point: [u8; 32] = unhex(hex)?.try_into().map_err(|_| "a point of 32 bytes")?;

        let decoded = VerifyingKey::from_bytes(&point)?;

        assert!(decoded.is_weak(), "{hex}");

        assert_eq!(decoded.to_edwards().compress().to_bytes(), point, "{hex}");

        let signature = signed_with_r(&point, input.as_bytes())?;

        let forged = format!("{input}.{}", base64url::encode(&signature));

        assert!(!Mode::Compact.verifies(&forged, &key.public()), "{hex}");
    }

    Ok(())
}
