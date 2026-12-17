use super::OctErrors;

use super::read_secret;

use crate::key::material::OctKeyErrors;

use super::super::private_members::Exports;

use super::super::classification::ClassificationErrors;

// RFC 7517 A.3: the A128KW key and the HMAC key of RFC 7515 A.1.
const K_16: &str = "GawgguFyGrWKav7AX4VKUg";

const K_64: &str =
    "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";

fn refused(k: &str) -> ClassificationErrors {
    match read_secret(k) {
        Ok(_) => panic!("read"),

        Err(error) => error,
    }
}

#[test]
fn reads_the_symmetric_keys_of_rfc_7517() {
    assert_eq!(read_secret(K_16).unwrap().len(), 16);

    assert_eq!(read_secret(K_64).unwrap().len(), 64);
}

#[test]
fn the_secret_is_the_decoded_k() {
    let key = read_secret("AQID").unwrap();

    assert_eq!(key.secret(), [1, 2, 3]);
}

#[test]
fn k_must_be_unpadded_canonical_base64url() {
    for k in [
        "GawgguFyGrWKav7AX4VKUg==",
        "GawgguFyGrWKav7AX4VKUg+/",
        "GawgguFyGrWKav7AX4VKUh",
        "GawgguFyGrWKav7AX4VKU",
        "Gawg guFyGrWKav7AX4VKUg",
    ] {
        assert_eq!(
            refused(k),
            ClassificationErrors::Oct(OctErrors::InvalidEncoding),
            "{k}"
        );
    }
}

#[test]
fn what_the_key_is_comes_through_as_its_kind() {
    // Every rule of the material is tested in keys: here, only that its refusal is not said as
    // one of how the JWK is written.
    assert_eq!(
        refused(""),
        ClassificationErrors::OctKey(OctKeyErrors::Empty)
    );
}

#[test]
fn a_secret_writes_its_kty_and_the_k_of_rfc_7517_a_3() {
    for k in [K_16, K_64] {
        let members = read_secret(k).unwrap().private_members().unwrap();

        assert_eq!(
            members.iter().collect::<Vec<_>>(),
            [("k", k), ("kty", "oct")]
        );
    }
}
