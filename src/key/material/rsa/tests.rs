use crypto_bigint::NonZero;

use crypto_bigint::BoxedUint;

use crate::base64url;

use super::RsaKeyErrors;

use super::RsaPublicKey;

use super::RsaPrivateKey;

use super::RsaPrivateComponents;

use super::super::duplicate::Duplicate;

use super::super::public_side::PublicSide;

/// RFC 7517 §A.2, decoded.
fn rfc(name: &str) -> Vec<u8> {
    let encoded = match name {
        "n" => {
            "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
        }

        "e" => "AQAB",

        "d" => {
            "X4cTteJY_gn4FYPsXB8rdXix5vwsg1FLN5E3EaG6RJoVH-HLLKD9M7dx5oo7GURknchnrRweUkC7hT5fJLM0WbFAKNLWY2vv7B6NqXSzUvxT0_YSfqijwp3RTzlBaCxWp4doFk5N2o8Gy_nHNKroADIkJ46pRUohsXywbReAdYaMwFs9tv8d_cPVY3i07a3t8MN6TNwm0dSawm9v47UiCl3Sk5ZiG7xojPLu4sbg1U2jx4IBTNBznbJSzFHK66jT8bgkuqsk0GjskDJk19Z4qwjwbsnn4j2WBii3RL-Us2lGVkY8fkFzme1z0HbIkfz0Y6mqnOYtqc0X4jfcKoAC8Q"
        }

        "p" => {
            "83i-7IvMGXoMXCskv73TKr8637FiO7Z27zv8oj6pbWUQyLPQBQxtPVnwD20R-60eTDmD2ujnMt5PoqMrm8RfmNhVWDtjjMmCMjOpSXicFHj7XOuVIYQyqVWlWEh6dN36GVZYk93N8Bc9vY41xy8B9RzzOGVQzXvNEvn7O0nVbfs"
        }

        "q" => {
            "3dfOR9cuYq-0S-mkFLzgItgMEfFzB2q3hWehMuG0oCuqnb3vobLyumqjVZQO1dIrdwgTnCdpYzBcOfW5r370AFXjiWft_NGEiovonizhKpo9VVS78TzFgxkIdrecRezsZ-1kYd_s1qDbxtkDEgfAITAG9LUnADun4vIcb6yelxk"
        }

        "dp" => {
            "G4sPXkc6Ya9y8oJW9_ILj4xuppu0lzi_H7VTkS8xj5SdX3coE0oimYwxIi2emTAue0UOa5dpgFGyBJ4c8tQ2VF402XRugKDTP8akYhFo5tAA77Qe_NmtuYZc3C3m3I24G2GvR5sSDxUyAN2zq8Lfn9EUms6rY3Ob8YeiKkTiBj0"
        }

        "dq" => {
            "s9lAH9fggBsoFR8Oac2R_E2gw282rT2kGOAhvIllETE1efrA6huUUvMfBcMpn8lqeW6vzznYY5SSQF7pMdC_agI3nG8Ibp1BUb0JUiraRNqUfLhcQb_d9GF4Dh7e74WbRsobRonujTYN1xCaP6TO61jvWrX-L18txXw494Q_cgk"
        }

        "qi" => {
            "GyM_p6JrXySiz1toFgKbWV-JdI3jQ4ypu9rbMWx3rQJBfmt0FoYzgUIZEVFEcOqwemRN81zoDAaa-Bk0KWNGDjJHZDdDmFhW3AN7lI-puxk_mHZGJ11rxyR8O55XLSe3SPmRfKwZI6yU24ZxvQKFYItdldUKGzO6Ia6zTKhAVRU"
        }

        _ => panic!("{name}"),
    };

    base64url::decode(encoded).unwrap()
}

const SECRET_NAMES: [&str; 6] = ["d", "p", "q", "dp", "dq", "qi"];

/// The components of RFC 7517 §A.2, owned, so a test can change one.
#[derive(Clone)]
struct Components {
    n: Vec<u8>,
    e: Vec<u8>,
    d: Vec<u8>,
    p: Vec<u8>,
    q: Vec<u8>,
    dp: Vec<u8>,
    dq: Vec<u8>,
    qi: Vec<u8>,
}

impl Components {
    fn rfc() -> Self {
        Self {
            n: rfc("n"),
            e: rfc("e"),
            d: rfc("d"),
            p: rfc("p"),
            q: rfc("q"),
            dp: rfc("dp"),
            dq: rfc("dq"),
            qi: rfc("qi"),
        }
    }

    fn with(mut self, name: &str, value: Vec<u8>) -> Self {
        match name {
            "n" => self.n = value,
            "e" => self.e = value,
            "d" => self.d = value,
            "p" => self.p = value,
            "q" => self.q = value,
            "dp" => self.dp = value,
            "dq" => self.dq = value,
            "qi" => self.qi = value,
            _ => panic!("{name}"),
        }

        self
    }

    fn private(&self) -> Result<RsaPrivateKey, RsaKeyErrors> {
        RsaPrivateKey::from_components(RsaPrivateComponents {
            n: &self.n,
            e: &self.e,
            d: &self.d,
            p: &self.p,
            q: &self.q,
            dp: &self.dp,
            dq: &self.dq,
            qi: &self.qi,
        })
    }
}

fn public(n: &[u8], e: &[u8]) -> Result<RsaPublicKey, RsaKeyErrors> {
    RsaPublicKey::from_components(n, e)
}

/// `bytes` with the lowest bit of its last byte flipped.
fn flipped(mut bytes: Vec<u8>) -> Vec<u8> {
    if let Some(last) = bytes.last_mut() {
        *last ^= 1;
    }

    bytes
}

fn int(bytes: &[u8]) -> BoxedUint {
    BoxedUint::from_be_slice(bytes, 4096).unwrap()
}

/// `value` big endian, leading zeros stripped.
fn bytes(value: &BoxedUint) -> Vec<u8> {
    let bytes = value.to_be_bytes();

    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());

    bytes.get(start..).unwrap().to_vec()
}

fn less_one(prime: &[u8]) -> BoxedUint {
    int(prime).wrapping_sub(BoxedUint::one_with_precision(4096))
}

#[test]
fn the_key_pair_of_rfc_7517_is_read() {
    let public = public(&rfc("n"), &rfc("e")).unwrap();

    assert_eq!(&*public.n(), rfc("n").as_slice());

    assert_eq!(&*public.e(), rfc("e").as_slice());

    let private = Components::rfc().private().unwrap();

    assert_eq!(private.public(), public);

    assert_eq!(private.duplicate().public(), public);
}

#[test]
fn a_leading_zero_of_n_or_e_is_the_same_number() {
    // How a number may be written, as DER does before a high bit, is the format's rule. Only of
    // the public ones: trimming a secret would take a time that depends on it.
    let zero_prefixed = |name: &str| [&[0u8][..], &rfc(name)].concat();

    assert!(public(&zero_prefixed("n"), &zero_prefixed("e")).is_ok());

    for name in ["n", "e"] {
        assert!(
            Components::rfc()
                .with(name, zero_prefixed(name))
                .private()
                .is_ok(),
            "{name}"
        );
    }
}

#[test]
fn a_secret_component_wider_than_n_is_not_of_the_key() {
    let wider = [&[0u8][..], &rfc("d")].concat();

    assert_eq!(
        Components::rfc().with("d", wider).private().err(),
        Some(RsaKeyErrors::KeyMismatch)
    );
}

#[test]
fn the_modulus_has_from_2048_to_4096_bits() {
    let n = rfc("n");

    // 2040 bits.
    assert_eq!(
        public(n.get(1..).unwrap(), &rfc("e")).err(),
        Some(RsaKeyErrors::TooShort)
    );

    // 2047 bits.
    let mut top_clear = n.clone();

    if let Some(first) = top_clear.first_mut() {
        *first &= 0x7f;
    }

    assert_eq!(
        public(&top_clear, &rfc("e")).err(),
        Some(RsaKeyErrors::TooShort)
    );

    // 4096 and 4097 bits, odd.
    let mut max = vec![0xffu8; 512];

    assert!(public(&max, &rfc("e")).is_ok());

    max.insert(0, 0x01);

    assert_eq!(public(&max, &rfc("e")).err(), Some(RsaKeyErrors::TooLong));

    // Refused before its bits are counted.
    assert_eq!(
        public(&vec![0xffu8; 100_000], &rfc("e")).err(),
        Some(RsaKeyErrors::TooLong)
    );

    // No modulus at all.
    for empty in [&[][..], &[0u8; 300][..]] {
        assert_eq!(public(empty, &rfc("e")).err(), Some(RsaKeyErrors::TooShort));
    }
}

#[test]
fn the_modulus_is_odd() {
    let mut n = rfc("n");

    if let Some(last) = n.last_mut() {
        *last &= 0xfe;
    }

    assert_eq!(public(&n, &rfc("e")).err(), Some(RsaKeyErrors::EvenModulus));
}

/// ROCA (CVE-2017-15361): the modulus of the key Wycheproof made with the primes of RSALib, in
/// `json_web_key_test.json`. 2049 bits, odd, with `e` of 65537: only its fingerprint refuses it.
#[test]
fn a_modulus_of_rsalib_is_refused() {
    let n = base64url::decode(
        "AanFpofbj7KjD4Lf-N2hVMKR7yewSyXhhbirIMTGpfYEhZ_lnt5UoK98DnKIgArXGTu3MaW_HhFw16HGaTDUHqPrId7fe4r11CqRw09yBFuW79V8sYIwHdzCaWflUI6auImYbVfoN9_nD5n8N8SY9DwXw7mwZM9wREPXoDPgOoIWl6q_MPsp7n0zs3Z5ZaiQWOOzl1S9OhwAfSiiOwz6efnXEaxuTEtPd7BjSx7NaFka8Dx9U7YqXy2RFj1O9PjyaDGuRh7YXsX3iMUSP_wSyHQg_c_qHRtKUsNSGCT7OZg0hzm2KphtjnayKJvC64vAbROBR4Ubg6Bxg9IQVZ-QYyE",
    )
    .unwrap();

    assert_eq!(
        public(&n, &rfc("e")).err(),
        Some(RsaKeyErrors::RocaFingerprint)
    );
}

#[test]
fn the_public_exponent_is_65537() {
    // e = 3 is the exponent of the forgeries of Bleichenbacher 2006.
    for e in [
        &[3u8][..],
        &[1, 0, 0],
        &[1, 0, 2],
        &[0xff],
        &[1, 0, 1, 1],
        &[],
    ] {
        assert_eq!(
            public(&rfc("n"), e).err(),
            Some(RsaKeyErrors::UnsupportedExponent),
            "{e:?}"
        );
    }
}

#[test]
fn every_secret_component_belongs_to_the_key() {
    for name in SECRET_NAMES {
        let components = Components::rfc();

        let changed = flipped(rfc(name));

        assert_eq!(
            components.with(name, changed).private().err(),
            Some(RsaKeyErrors::KeyMismatch),
            "{name}"
        );
    }
}

#[test]
fn p_and_q_in_each_others_place_are_not_the_key() {
    let components = Components::rfc().with("p", rfc("q")).with("q", rfc("p"));

    assert_eq!(components.private().err(), Some(RsaKeyErrors::KeyMismatch));
}

#[test]
fn d_is_below_the_modulus() {
    let components = Components::rfc().with("d", rfc("n"));

    assert_eq!(components.private().err(), Some(RsaKeyErrors::KeyMismatch));
}

#[test]
fn the_private_components_are_of_this_modulus() {
    // Another modulus of the same size: the private components are of another key.
    let mut n = rfc("n");

    if let Some(byte) = n.get_mut(100) {
        *byte ^= 0x10;
    }

    let components = Components::rfc().with("n", n);

    assert_eq!(components.private().err(), Some(RsaKeyErrors::KeyMismatch));
}

#[test]
fn the_public_rules_hold_for_a_private_key() {
    assert_eq!(
        Components::rfc().with("e", vec![3]).private().err(),
        Some(RsaKeyErrors::UnsupportedExponent)
    );
}

#[test]
fn d_agrees_with_dp_and_with_dq() {
    // Odd, below n and long enough, so the backend takes it: only the check of d refuses it.
    let off_p = int(&rfc("d")).wrapping_add(less_one(&rfc("q")));

    assert_eq!(
        Components::rfc().with("d", bytes(&off_p)).private().err(),
        Some(RsaKeyErrors::KeyMismatch)
    );

    let off_q = int(&rfc("d")).wrapping_add(less_one(&rfc("p")));

    assert_eq!(
        Components::rfc().with("d", bytes(&off_q)).private().err(),
        Some(RsaKeyErrors::KeyMismatch)
    );
}

#[test]
fn d_dp_and_dq_that_agree_but_are_not_the_inverse_of_e_are_refused() {
    // Consistent with each other, so only a signature checked against n and e refuses them.
    let d = int(&rfc("d")).wrapping_add(BoxedUint::from_be_slice(&[2], 4096).unwrap());

    let dp = d.rem(&NonZero::new(less_one(&rfc("p"))).unwrap());

    let dq = d.rem(&NonZero::new(less_one(&rfc("q"))).unwrap());

    let components = Components::rfc()
        .with("d", bytes(&d))
        .with("dp", bytes(&dp))
        .with("dq", bytes(&dq));

    assert_eq!(components.private().err(), Some(RsaKeyErrors::KeyMismatch));
}

#[test]
fn dp_dq_and_qi_are_compared_and_not_only_read() {
    // The backend computes them from d, p and q: one given that is off by one is still refused.
    for name in ["dp", "dq", "qi"] {
        let off = bytes(&int(&rfc(name)).wrapping_add(BoxedUint::one_with_precision(4096)));

        assert_eq!(
            Components::rfc().with(name, off).private().err(),
            Some(RsaKeyErrors::KeyMismatch),
            "{name}"
        );
    }
}
