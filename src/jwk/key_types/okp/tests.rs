use crate::base64url;

use crate::jwa::Curve;

use super::OkpErrors;

use crate::key::material::Ed25519Errors;

use super::OkpPublicKey;

use super::OkpPrivateKey;

use super::super::private_members::Exports;

use super::super::public_members::Publishes;

use super::super::classification::ClassificationErrors;

// RFC 8037 §A.1.
const X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

const D: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";

/// The identity, of order 1: `y = 1`.
const IDENTITY: [u8; 32] = {
    let mut bytes = [0u8; 32];

    bytes[0] = 1;

    bytes
};

fn b64(bytes: &[u8]) -> String {
    base64url::encode(bytes)
}

fn decoded(member: &str) -> Vec<u8> {
    base64url::decode(member).unwrap()
}

/// What the family refuses about how the key is written.
fn okp(error: OkpErrors) -> ClassificationErrors {
    ClassificationErrors::Okp(error)
}

fn public(crv: &str, x: &str) -> Result<OkpPublicKey, ClassificationErrors> {
    OkpPublicKey::read(crv, x)
}

fn private(crv: &str, x: &str, d: &str) -> Result<OkpPrivateKey, ClassificationErrors> {
    OkpPrivateKey::read(crv, x, d)
}

#[test]
fn reads_the_public_key_of_rfc_8037() {
    let okp = public("Ed25519", X).unwrap();

    assert!(matches!(okp, OkpPublicKey::Ed25519(_)));

    assert_eq!(okp.curve(), Curve::Ed25519);
}

#[test]
fn reads_the_private_key_of_rfc_8037() {
    let okp = private("Ed25519", X, D).unwrap();

    assert!(matches!(okp, OkpPrivateKey::Ed25519(_)));

    assert_eq!(okp.curve(), Curve::Ed25519);
}

#[test]
fn the_public_half_of_a_private_key_is_its_public_key() {
    let from_private = private("Ed25519", X, D).unwrap().public();

    assert_eq!(from_private, public("Ed25519", X).unwrap());
}

#[test]
fn a_crv_that_is_not_registered_is_unknown() {
    for crv in [
        "",
        "ed25519",
        "Ed25519 ",
        "ED25519",
        "Ed-25519",
        "EdDSA",
        "Curve25519",
    ] {
        assert_eq!(
            public(crv, X).err(),
            Some(okp(OkpErrors::UnknownCurve)),
            "{crv:?}"
        );

        assert_eq!(
            private(crv, X, D).err(),
            Some(okp(OkpErrors::UnknownCurve)),
            "{crv:?}"
        );
    }
}

#[test]
fn a_crv_of_ec_is_foreign() {
    for crv in ["P-256", "P-384", "P-521", "secp256k1"] {
        assert_eq!(
            public(crv, X).err(),
            Some(okp(OkpErrors::ForeignCurve)),
            "{crv}"
        );

        assert_eq!(
            private(crv, X, D).err(),
            Some(okp(OkpErrors::ForeignCurve)),
            "{crv}"
        );
    }
}

#[test]
fn x25519_ed448_and_x448_are_not_read() {
    for crv in ["X25519", "Ed448", "X448"] {
        assert_eq!(
            public(crv, X).err(),
            Some(okp(OkpErrors::UnsupportedCurve)),
            "{crv}"
        );

        assert_eq!(
            private(crv, X, D).err(),
            Some(okp(OkpErrors::UnsupportedCurve)),
            "{crv}"
        );
    }
}

#[test]
fn x_and_d_are_canonical_base64url() {
    // `/` is the standard alphabet's `_`.
    assert!(X.contains('_') && D.contains('_'));

    for (name, value) in [("x", X), ("d", D)] {
        for bad in [
            format!("{value}="),
            format!(" {value}"),
            value.replacen('_', "/", 1),
        ] {
            let (x, d) = if name == "x" {
                (bad.as_str(), D)
            } else {
                (X, bad.as_str())
            };

            assert_eq!(
                private("Ed25519", x, d).err(),
                Some(okp(OkpErrors::InvalidEncoding(name))),
                "{name}: {bad}"
            );
        }
    }

    assert_eq!(
        public("Ed25519", &format!("{X}=")).err(),
        Some(okp(OkpErrors::InvalidEncoding("x")))
    );
}

#[test]
fn x_and_d_are_exactly_32_bytes() {
    // RFC 8032 §5.1.5: the public key and the seed are 32 bytes, neither shorter nor longer.
    for (name, value) in [("x", X), ("d", D)] {
        let bytes = decoded(value);

        let shorter = b64(bytes.get(1..).unwrap());

        let longer = b64(&[&bytes[..], &[0u8][..]].concat());

        for bad in [shorter.as_str(), longer.as_str(), ""] {
            let (x, d) = if name == "x" { (bad, D) } else { (X, bad) };

            assert_eq!(
                private("Ed25519", x, d).err(),
                Some(okp(OkpErrors::InvalidLength(name))),
                "{name}: {bad}"
            );
        }
    }

    assert_eq!(
        public("Ed25519", "").err(),
        Some(okp(OkpErrors::InvalidLength("x")))
    );
}

#[test]
fn what_the_key_is_comes_through_as_its_curve() {
    // Every rule of the material is tested in keys: here, only that its refusal is not said as
    // one of how the JWK is written.
    assert_eq!(
        public("Ed25519", &b64(&IDENTITY)).err(),
        Some(ClassificationErrors::Ed25519(Ed25519Errors::SmallOrder))
    );

    assert_eq!(
        private("Ed25519", &b64(&IDENTITY), D).err(),
        Some(ClassificationErrors::Ed25519(Ed25519Errors::SmallOrder))
    );

    assert_eq!(
        private("Ed25519", X, &b64(&[7u8; 32])).err(),
        Some(ClassificationErrors::Ed25519(Ed25519Errors::KeyMismatch))
    );
}

#[test]
fn an_ed25519_key_writes_crv_kty_and_x() {
    assert_eq!(
        public("Ed25519", X)
            .unwrap()
            .public_members()
            .thumbprint_json(),
        format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{X}"}}"#)
    );
}

#[test]
fn a_private_key_writes_the_members_of_its_public_key() {
    assert_eq!(
        private("Ed25519", X, D).unwrap().public().public_members(),
        public("Ed25519", X).unwrap().public_members()
    );
}

#[test]
fn an_ed25519_private_key_writes_the_members_of_rfc_8037_a_1() {
    let OkpPrivateKey::Ed25519(key) = private("Ed25519", X, D).unwrap();

    let members = key.private_members().unwrap();

    assert_eq!(
        members.iter().collect::<Vec<_>>(),
        [("crv", "Ed25519"), ("d", D), ("kty", "OKP"), ("x", X)]
    );
}
