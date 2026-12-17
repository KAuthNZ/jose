use p256::NistP256;

use p384::NistP384;

use p521::NistP521;

use elliptic_curve::SecretKey;

use elliptic_curve::FieldBytes;

use elliptic_curve::CurveArithmetic;

use elliptic_curve::point::AffineCoordinates;

use elliptic_curve::array::typenum::Unsigned;

use crate::base64url;

use super::EcCurveErrors;

use super::EcCurvePublicKey;

use super::EcCurvePrivateKey;

use super::super::duplicate::Duplicate;

use super::super::public_side::PublicSide;

/// The prime of the field of P-256, big endian (SEC 2 §2.4.2).
const P256_P: &str = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";

/// The order of the group of P-256, big endian (SEC 2 §2.4.2).
const P256_N: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// `a - b` as big endian numbers of the same length, `a >= b`.
fn sub(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut borrow = 0i16;

    let mut out: Vec<u8> = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .map(|(x, y)| {
            let mut diff = *x as i16 - *y as i16 - borrow;

            borrow = (diff < 0) as i16;

            if diff < 0 {
                diff += 256;
            }

            diff as u8
        })
        .collect();

    out.reverse();
    out
}

fn field<C>(bytes: &[u8]) -> FieldBytes<C>
where
    C: CurveArithmetic,
{
    FieldBytes::<C>::try_from(bytes).unwrap()
}

/// The P-256 key of RFC 7517 §A.1 and §A.2: `x`, `y` and `d`.
fn rfc_7517() -> (
    FieldBytes<NistP256>,
    FieldBytes<NistP256>,
    FieldBytes<NistP256>,
) {
    let decoded = |member: &str| field::<NistP256>(&base64url::decode(member).unwrap());

    (
        decoded("MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4"),
        decoded("4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"),
        decoded("870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE"),
    )
}

/// `(x, y, d)` of a key of curve `C`, `d` filled with `fill`.
fn key_of<C>(fill: u8) -> (FieldBytes<C>, FieldBytes<C>, FieldBytes<C>)
where
    C: CurveArithmetic,
{
    let d = vec![fill; C::FieldBytesSize::USIZE];

    let point = *SecretKey::<C>::from_slice(&d)
        .unwrap()
        .public_key()
        .as_affine();

    (point.x(), point.y(), field::<C>(&d))
}

#[test]
fn the_key_pair_of_rfc_7517_is_read() {
    let (x, y, d) = rfc_7517();

    let public = EcCurvePublicKey::<NistP256>::from_coordinates(&x, &y).unwrap();

    let private = EcCurvePrivateKey::<NistP256>::from_bytes(&x, &y, &d).unwrap();

    assert_eq!(public.x(), x);

    assert_eq!(public.y(), y);

    assert_eq!(private.public(), public);

    assert_eq!(private.duplicate().public(), public);
}

#[test]
fn p384_and_p521_are_read() {
    let (x, y, d) = key_of::<NistP384>(0x11);

    assert!(EcCurvePrivateKey::<NistP384>::from_bytes(&x, &y, &d).is_ok());

    // The top byte of a P-521 scalar is 0 or 1.
    let (x, y, d) = key_of::<NistP521>(0x01);

    assert!(EcCurvePrivateKey::<NistP521>::from_bytes(&x, &y, &d).is_ok());
}

#[test]
fn a_point_off_the_curve_is_refused() {
    // The start of the invalid curve attacks: a point of another curve, sent as one of this one.
    let (x, mut y, d) = rfc_7517();

    if let Some(last) = y.last_mut() {
        *last ^= 1;
    }

    assert_eq!(
        EcCurvePublicKey::<NistP256>::from_coordinates(&x, &y).err(),
        Some(EcCurveErrors::NotOnCurve)
    );

    assert_eq!(
        EcCurvePrivateKey::<NistP256>::from_bytes(&x, &y, &d).err(),
        Some(EcCurveErrors::NotOnCurve)
    );

    let zero = field::<NistP256>(&[0u8; 32]);

    assert_eq!(
        EcCurvePublicKey::<NistP256>::from_coordinates(&zero, &zero).err(),
        Some(EcCurveErrors::NotOnCurve)
    );
}

#[test]
fn a_coordinate_at_or_above_the_prime_is_refused() {
    // x + p would be the same x modulo p: two encodings of one point.
    let (x, y, _) = rfc_7517();

    for bad in [
        field::<NistP256>(&unhex(P256_P)),
        field::<NistP256>(&[0xffu8; 32]),
    ] {
        assert_eq!(
            EcCurvePublicKey::<NistP256>::from_coordinates(&bad, &y).err(),
            Some(EcCurveErrors::NotOnCurve)
        );

        assert_eq!(
            EcCurvePublicKey::<NistP256>::from_coordinates(&x, &bad).err(),
            Some(EcCurveErrors::NotOnCurve)
        );
    }
}

#[test]
fn d_is_from_1_to_the_order_minus_1() {
    let (x, y, _) = rfc_7517();

    for bad in [
        field::<NistP256>(&[0u8; 32]),
        field::<NistP256>(&unhex(P256_N)),
        field::<NistP256>(&[0xffu8; 32]),
    ] {
        assert_eq!(
            EcCurvePrivateKey::<NistP256>::from_bytes(&x, &y, &bad).err(),
            Some(EcCurveErrors::InvalidSecret),
            "{bad:?}"
        );
    }
}

#[test]
fn d_of_another_key_is_refused() {
    // Signing with one key and publishing another.
    let (x, y, _) = rfc_7517();

    let (_, _, other) = key_of::<NistP256>(0x22);

    assert_eq!(
        EcCurvePrivateKey::<NistP256>::from_bytes(&x, &y, &other).err(),
        Some(EcCurveErrors::KeyMismatch)
    );
}

#[test]
fn the_other_point_of_the_same_x_is_not_the_key_of_d() {
    // (x, p - y) is on the curve too: only the check against d tells them apart.
    let (x, y, d) = rfc_7517();

    let minus_y = field::<NistP256>(&sub(&unhex(P256_P), &y));

    assert!(EcCurvePublicKey::<NistP256>::from_coordinates(&x, &minus_y).is_ok());

    assert_eq!(
        EcCurvePrivateKey::<NistP256>::from_bytes(&x, &minus_y, &d).err(),
        Some(EcCurveErrors::KeyMismatch)
    );
}
