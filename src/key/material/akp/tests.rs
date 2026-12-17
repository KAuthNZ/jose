use ml_dsa::MlDsa44;

use ml_dsa::MlDsa65;

use ml_dsa::MlDsa87;

use crate::base64url;

use serde_json::Value;

use super::MlDsaErrors;

use ml_dsa::MlDsaParams;

use super::MlDsaPublicKey;

use super::MlDsaPrivateKey;

use ml_dsa::EncodedVerifyingKey;

use super::super::public_side::PublicSide;

const RFC_9964_KEYS: &str = include_str!("../../../../testdata/akp/rfc9964_ml_dsa_keys.json");

/// The `pub` and the seed of RFC 9964 A.1 for `alg`: a seed of 32 zero bytes.
fn rfc_9964<P>(alg: &str) -> (EncodedVerifyingKey<P>, [u8; 32])
where
    P: MlDsaParams,
{
    let Value::Array(keys) = serde_json::from_str(RFC_9964_KEYS).unwrap() else {
        panic!("not an array");
    };

    let key = keys
        .iter()
        .find(|key| key.get("alg").and_then(Value::as_str) == Some(alg))
        .unwrap();

    let [public, seed] = ["pub", "priv"]
        .map(|name| base64url::decode(key.get(name).and_then(Value::as_str).unwrap()).unwrap());

    (
        EncodedVerifyingKey::<P>::try_from(public.as_slice()).unwrap(),
        seed.try_into().unwrap(),
    )
}

/// RFC 9964 A.1: the seed expands to the `pub` printed with it.
fn the_key_pair_of_rfc_9964_is_read<P>(alg: &str)
where
    P: MlDsaParams,
{
    let (public, seed) = rfc_9964::<P>(alg);

    let private = MlDsaPrivateKey::<P>::from_bytes(&public, &seed).unwrap();

    assert_eq!(private.public().to_bytes(), public, "{alg}");
}

/// RFC 9964 §7.3 asks the input of `pkDecode` to be in its ranges, and every 10 bits of `t1` are:
/// its length is the only rule. Read and written back, the bytes are the same, so a key is
/// published as it was read. Every coefficient at 0, every one at 1023, the top of its range, and
/// every byte value at every offset.
fn any_bytes_of_its_length_are_a_public_key_written_back_as_read<P>(alg: &str)
where
    P: MlDsaParams,
{
    let mut ramp = EncodedVerifyingKey::<P>::default();

    for (index, byte) in ramp.iter_mut().enumerate() {
        *byte = index as u8;
    }

    let zeros = EncodedVerifyingKey::<P>::default();

    let ones = EncodedVerifyingKey::<P>::from_fn(|_| 0xff);

    for bytes in [zeros, ones, ramp] {
        assert_eq!(
            MlDsaPublicKey::<P>::from_bytes(&bytes).to_bytes(),
            bytes,
            "{alg}"
        );
    }
}

/// RFC 9964 §7.4: signing with one key and publishing another. Each part of `pub` counts: `rho`
/// at its start, and `t1` at its end.
fn a_seed_of_another_key_is_refused<P>(alg: &str)
where
    P: MlDsaParams,
{
    let (public, seed) = rfc_9964::<P>(alg);

    let other = MlDsaPrivateKey::<P>::from_seed(&[7u8; 32])
        .public()
        .to_bytes();

    assert_eq!(
        MlDsaPrivateKey::<P>::from_bytes(&public, &[7u8; 32]).err(),
        Some(MlDsaErrors::KeyMismatch),
        "{alg}"
    );

    assert_eq!(
        MlDsaPrivateKey::<P>::from_bytes(&other, &seed).err(),
        Some(MlDsaErrors::KeyMismatch),
        "{alg}"
    );

    for index in [0, public.len() - 1] {
        let mut tampered = public.clone();

        tampered[index] ^= 1;

        assert_eq!(
            MlDsaPrivateKey::<P>::from_bytes(&tampered, &seed).err(),
            Some(MlDsaErrors::KeyMismatch),
            "{alg} at {index}"
        );
    }
}

#[test]
fn the_key_pairs_of_rfc_9964_are_read() {
    the_key_pair_of_rfc_9964_is_read::<MlDsa44>("ML-DSA-44");

    the_key_pair_of_rfc_9964_is_read::<MlDsa65>("ML-DSA-65");

    the_key_pair_of_rfc_9964_is_read::<MlDsa87>("ML-DSA-87");
}

#[test]
fn any_bytes_of_its_length_are_a_public_key() {
    any_bytes_of_its_length_are_a_public_key_written_back_as_read::<MlDsa44>("ML-DSA-44");

    any_bytes_of_its_length_are_a_public_key_written_back_as_read::<MlDsa65>("ML-DSA-65");

    any_bytes_of_its_length_are_a_public_key_written_back_as_read::<MlDsa87>("ML-DSA-87");
}

#[test]
fn a_seed_of_another_key_is_refused_in_each_set() {
    a_seed_of_another_key_is_refused::<MlDsa44>("ML-DSA-44");

    a_seed_of_another_key_is_refused::<MlDsa65>("ML-DSA-65");

    a_seed_of_another_key_is_refused::<MlDsa87>("ML-DSA-87");
}
