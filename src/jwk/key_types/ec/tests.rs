use p256::NistP256;

use p384::NistP384;

use p521::NistP521;

use elliptic_curve::SecretKey;

use elliptic_curve::CurveArithmetic;

use elliptic_curve::point::AffineCoordinates;

use elliptic_curve::array::typenum::Unsigned;

use crate::base64url;

use crate::jwa::Curve;

use super::EcErrors;

use crate::key::material::EcCurveErrors;

use super::EcPublicKey;

use super::EcPrivateKey;

use super::super::private_members::Exports;

use super::super::public_members::Publishes;

use super::super::private_members::PrivateMembers;

use super::super::classification::ClassificationErrors;

// RFC 7517 §A.1 and §A.2: the same P-256 key, public and private.
const X: &str = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4";

const Y: &str = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM";

const D: &str = "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE";

fn b64(bytes: &[u8]) -> String {
    base64url::encode(bytes)
}

fn decoded(member: &str) -> Vec<u8> {
    base64url::decode(member).unwrap()
}

/// What the family refuses about how the key is written.
fn ec(error: EcErrors) -> ClassificationErrors {
    ClassificationErrors::Ec(error)
}

fn public(crv: &str, x: &str, y: &str) -> Result<EcPublicKey, ClassificationErrors> {
    EcPublicKey::read(crv, x, y)
}

fn private(crv: &str, x: &str, y: &str, d: &str) -> Result<EcPrivateKey, ClassificationErrors> {
    EcPrivateKey::read(crv, x, y, d)
}

/// `(x, y, d)` of a key of curve `C`, `d` filled with `fill`, for curves without a vector here.
fn key_of<C>(fill: u8) -> (String, String, String)
where
    C: CurveArithmetic,
{
    let d = vec![fill; C::FieldBytesSize::USIZE];

    let point = *SecretKey::<C>::from_slice(&d)
        .unwrap()
        .public_key()
        .as_affine();

    (b64(&point.x()), b64(&point.y()), b64(&d))
}

/// `(x, y, d)` of a key of curve `C` whose `d` starts with two zero bytes.
fn key_with_leading_zeros<C>() -> (String, String, String)
where
    C: CurveArithmetic,
{
    let mut d = vec![0x11; C::FieldBytesSize::USIZE];

    for byte in d.iter_mut().take(2) {
        *byte = 0;
    }

    let point = *SecretKey::<C>::from_slice(&d)
        .unwrap()
        .public_key()
        .as_affine();

    (b64(&point.x()), b64(&point.y()), b64(&d))
}

/// What the material of any curve exports: the enum is of what was read unbound.
fn exported(private: &EcPrivateKey) -> PrivateMembers {
    match private {
        EcPrivateKey::P256(key) => key.private_members(),

        EcPrivateKey::P384(key) => key.private_members(),

        EcPrivateKey::P521(key) => key.private_members(),
    }
    .unwrap()
}

#[test]
fn reads_the_public_key_of_rfc_7517() {
    let ec = public("P-256", X, Y).unwrap();

    assert!(matches!(ec, EcPublicKey::P256(_)));

    assert_eq!(ec.curve(), Curve::P256);
}

#[test]
fn reads_the_private_key_of_rfc_7517() {
    let ec = private("P-256", X, Y, D).unwrap();

    assert!(matches!(ec, EcPrivateKey::P256(_)));

    assert_eq!(ec.curve(), Curve::P256);
}

#[test]
fn the_public_half_of_a_private_key_is_its_public_key() {
    let from_private = private("P-256", X, Y, D).unwrap().public();

    assert_eq!(from_private, public("P-256", X, Y).unwrap());
}

#[test]
fn reads_p384_and_p521() {
    let (x, y, d) = key_of::<NistP384>(0x11);

    assert_eq!(public("P-384", &x, &y).unwrap().curve(), Curve::P384);

    assert_eq!(private("P-384", &x, &y, &d).unwrap().curve(), Curve::P384);

    // The top byte of a P-521 scalar is 0 or 1.
    let (x, y, d) = key_of::<NistP521>(0x01);

    assert_eq!(decoded(&x).len(), 66);

    assert_eq!(public("P-521", &x, &y).unwrap().curve(), Curve::P521);

    assert_eq!(private("P-521", &x, &y, &d).unwrap().curve(), Curve::P521);
}

#[test]
fn a_crv_that_is_not_registered_is_unknown() {
    for crv in [
        "",
        "p-256",
        "P256",
        "P-256 ",
        "P-257",
        "secp256r1",
        "prime256v1",
    ] {
        assert_eq!(
            public(crv, X, Y).err(),
            Some(ec(EcErrors::UnknownCurve)),
            "{crv:?}"
        );

        assert_eq!(
            private(crv, X, Y, D).err(),
            Some(ec(EcErrors::UnknownCurve)),
            "{crv:?}"
        );
    }
}

#[test]
fn a_crv_of_okp_is_foreign() {
    for crv in ["Ed25519", "Ed448", "X25519", "X448"] {
        assert_eq!(
            public(crv, X, Y).err(),
            Some(ec(EcErrors::ForeignCurve)),
            "{crv}"
        );

        assert_eq!(
            private(crv, X, Y, D).err(),
            Some(ec(EcErrors::ForeignCurve)),
            "{crv}"
        );
    }
}

#[test]
fn secp256k1_is_not_read() {
    assert_eq!(
        public("secp256k1", X, Y).err(),
        Some(ec(EcErrors::UnsupportedCurve))
    );

    assert_eq!(
        private("secp256k1", X, Y, D).err(),
        Some(ec(EcErrors::UnsupportedCurve))
    );
}

#[test]
fn a_coordinate_is_canonical_base64url() {
    let padded = format!("{X}=");

    // `+` is of the standard alphabet, not of base64url.
    let standard = X.replacen('M', "+", 1);

    let spaced = format!(" {X}");

    for bad in [padded.as_str(), standard.as_str(), spaced.as_str(), "*"] {
        assert_eq!(
            public("P-256", bad, Y).err(),
            Some(ec(EcErrors::InvalidEncoding("x"))),
            "{bad}"
        );

        assert_eq!(
            public("P-256", X, bad).err(),
            Some(ec(EcErrors::InvalidEncoding("y"))),
            "{bad}"
        );
    }
}

#[test]
fn a_coordinate_has_exactly_the_size_of_the_field() {
    // RFC 7518 §6.2.1.2: leading zeros kept, so neither shorter nor longer is the same number.
    let x = decoded(X);

    let shorter = b64(x.get(1..).unwrap());

    let longer = b64(&[&[0u8][..], &x].concat());

    for bad in [shorter.as_str(), longer.as_str(), ""] {
        assert_eq!(
            public("P-256", bad, Y).err(),
            Some(ec(EcErrors::InvalidLength("x"))),
            "{bad}"
        );

        assert_eq!(
            public("P-256", X, bad).err(),
            Some(ec(EcErrors::InvalidLength("y"))),
            "{bad}"
        );
    }

    // A P-256 point is not a P-384 one: the size is the curve's, not the input's.
    assert_eq!(
        public("P-384", X, Y).err(),
        Some(ec(EcErrors::InvalidLength("x")))
    );
}

#[test]
fn d_is_canonical_base64url_of_the_size_of_the_curve() {
    let padded = format!("{D}=");

    assert_eq!(
        private("P-256", X, Y, &padded).err(),
        Some(ec(EcErrors::InvalidEncoding("d")))
    );

    // RFC 7518 §6.2.2.1: the full size of the order, leading zeros kept.
    let d = decoded(D);

    let shorter = b64(d.get(1..).unwrap());

    let longer = b64(&[&[0u8][..], &d].concat());

    for bad in [shorter.as_str(), longer.as_str(), ""] {
        assert_eq!(
            private("P-256", X, Y, bad).err(),
            Some(ec(EcErrors::InvalidLength("d"))),
            "{bad}"
        );
    }
}

#[test]
fn what_the_key_is_comes_through_as_its_curve() {
    // Every rule of the material is tested in keys: here, only that its refusal is not said as
    // one of how the JWK is written.
    let mut y = decoded(Y);

    if let Some(last) = y.last_mut() {
        *last ^= 1;
    }

    assert_eq!(
        public("P-256", X, &b64(&y)).err(),
        Some(ClassificationErrors::EcCurve(EcCurveErrors::NotOnCurve))
    );

    assert_eq!(
        private("P-256", X, Y, &b64(&[0u8; 32])).err(),
        Some(ClassificationErrors::EcCurve(EcCurveErrors::InvalidSecret))
    );

    let (_, _, other) = key_of::<p256::NistP256>(0x22);

    assert_eq!(
        private("P-256", X, Y, &other).err(),
        Some(ClassificationErrors::EcCurve(EcCurveErrors::KeyMismatch))
    );
}

#[test]
fn a_p256_key_writes_crv_kty_x_and_y() {
    assert_eq!(
        public("P-256", X, Y)
            .unwrap()
            .public_members()
            .thumbprint_json(),
        format!(r#"{{"crv":"P-256","kty":"EC","x":"{X}","y":"{Y}"}}"#)
    );
}

#[test]
fn a_private_key_writes_the_members_of_its_public_key() {
    assert_eq!(
        private("P-256", X, Y, D).unwrap().public().public_members(),
        public("P-256", X, Y).unwrap().public_members()
    );
}

#[test]
fn a_p521_coordinate_keeps_its_leading_zero_byte() {
    // 521 bits in 66 bytes: the first byte of x is 0 or 1, so a leading zero is common. Each `d`
    // starts with a zero byte to stay below the order of the group.
    let (x, y) = (1u8..=255)
        .map(|fill| {
            let mut d = [fill; 66];

            d[0] = 0;

            let point = *SecretKey::<NistP521>::from_slice(&d)
                .unwrap()
                .public_key()
                .as_affine();

            (b64(&point.x()), b64(&point.y()))
        })
        .find(|(x, _)| decoded(x).first() == Some(&0))
        .unwrap();

    let members = public("P-521", &x, &y).unwrap().public_members();

    for (name, value) in members.iter().filter(|(name, _)| ["x", "y"].contains(name)) {
        assert_eq!(decoded(value).len(), 66, "{name}");
    }

    assert!(
        members
            .iter()
            .any(|(name, value)| name == "x" && value == x)
    );
}

#[test]
fn a_p256_private_key_writes_the_members_of_rfc_7517_a_2() {
    let members = exported(&private("P-256", X, Y, D).unwrap());

    assert_eq!(
        members.iter().collect::<Vec<_>>(),
        [
            ("crv", "P-256"),
            ("d", D),
            ("kty", "EC"),
            ("x", X),
            ("y", Y)
        ]
    );
}

#[test]
fn d_is_written_the_full_size_of_its_field_leading_zeros_kept() {
    for (crv, size, (x, y, d)) in [
        ("P-256", 32, key_with_leading_zeros::<NistP256>()),
        ("P-384", 48, key_with_leading_zeros::<NistP384>()),
        ("P-521", 66, key_with_leading_zeros::<NistP521>()),
    ] {
        let members = exported(&private(crv, &x, &y, &d).unwrap());

        let written = members
            .iter()
            .find(|(name, _)| *name == "d")
            .map(|(_, value)| value);

        assert_eq!(written, Some(d.as_str()), "{crv}");

        assert_eq!(decoded(&d).len(), size, "{crv}");
    }
}
