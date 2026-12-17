use crate::base64url;

use super::RsaErrors;

use crate::key::material::RsaKeyErrors;

use crate::key::material::PublicSide;

use super::read_public;

use super::read_private;

use crate::key::material::RsaPublicKey;

use crate::key::material::RsaPrivateKey;

use super::RsaPrivateKeyMembers;

use super::super::private_members::Exports;

use super::super::public_members::Publishes;

use super::super::classification::ClassificationErrors;

// RFC 7517 §A.2, taken from the text of the RFC.
const N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";

const E: &str = "AQAB";

const D: &str = "X4cTteJY_gn4FYPsXB8rdXix5vwsg1FLN5E3EaG6RJoVH-HLLKD9M7dx5oo7GURknchnrRweUkC7hT5fJLM0WbFAKNLWY2vv7B6NqXSzUvxT0_YSfqijwp3RTzlBaCxWp4doFk5N2o8Gy_nHNKroADIkJ46pRUohsXywbReAdYaMwFs9tv8d_cPVY3i07a3t8MN6TNwm0dSawm9v47UiCl3Sk5ZiG7xojPLu4sbg1U2jx4IBTNBznbJSzFHK66jT8bgkuqsk0GjskDJk19Z4qwjwbsnn4j2WBii3RL-Us2lGVkY8fkFzme1z0HbIkfz0Y6mqnOYtqc0X4jfcKoAC8Q";

const P: &str = "83i-7IvMGXoMXCskv73TKr8637FiO7Z27zv8oj6pbWUQyLPQBQxtPVnwD20R-60eTDmD2ujnMt5PoqMrm8RfmNhVWDtjjMmCMjOpSXicFHj7XOuVIYQyqVWlWEh6dN36GVZYk93N8Bc9vY41xy8B9RzzOGVQzXvNEvn7O0nVbfs";

const Q: &str = "3dfOR9cuYq-0S-mkFLzgItgMEfFzB2q3hWehMuG0oCuqnb3vobLyumqjVZQO1dIrdwgTnCdpYzBcOfW5r370AFXjiWft_NGEiovonizhKpo9VVS78TzFgxkIdrecRezsZ-1kYd_s1qDbxtkDEgfAITAG9LUnADun4vIcb6yelxk";

const DP: &str = "G4sPXkc6Ya9y8oJW9_ILj4xuppu0lzi_H7VTkS8xj5SdX3coE0oimYwxIi2emTAue0UOa5dpgFGyBJ4c8tQ2VF402XRugKDTP8akYhFo5tAA77Qe_NmtuYZc3C3m3I24G2GvR5sSDxUyAN2zq8Lfn9EUms6rY3Ob8YeiKkTiBj0";

const DQ: &str = "s9lAH9fggBsoFR8Oac2R_E2gw282rT2kGOAhvIllETE1efrA6huUUvMfBcMpn8lqeW6vzznYY5SSQF7pMdC_agI3nG8Ibp1BUb0JUiraRNqUfLhcQb_d9GF4Dh7e74WbRsobRonujTYN1xCaP6TO61jvWrX-L18txXw494Q_cgk";

const QI: &str = "GyM_p6JrXySiz1toFgKbWV-JdI3jQ4ypu9rbMWx3rQJBfmt0FoYzgUIZEVFEcOqwemRN81zoDAaa-Bk0KWNGDjJHZDdDmFhW3AN7lI-puxk_mHZGJ11rxyR8O55XLSe3SPmRfKwZI6yU24ZxvQKFYItdldUKGzO6Ia6zTKhAVRU";

/// The members of RFC 7517 §A.2 as owned strings, so a test can change one.
#[derive(Clone)]
struct Members {
    n: String,
    e: String,
    d: String,
    p: String,
    q: String,
    dp: String,
    dq: String,
    qi: String,
}

impl Members {
    fn rfc() -> Self {
        Self {
            n: N.to_owned(),
            e: E.to_owned(),
            d: D.to_owned(),
            p: P.to_owned(),
            q: Q.to_owned(),
            dp: DP.to_owned(),
            dq: DQ.to_owned(),
            qi: QI.to_owned(),
        }
    }

    fn with(mut self, name: &str, value: String) -> Self {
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

    fn get(&self, name: &str) -> &str {
        match name {
            "n" => &self.n,
            "e" => &self.e,
            "d" => &self.d,
            "p" => &self.p,
            "q" => &self.q,
            "dp" => &self.dp,
            "dq" => &self.dq,
            "qi" => &self.qi,
            _ => panic!("{name}"),
        }
    }

    fn private(&self) -> Result<RsaPrivateKey, ClassificationErrors> {
        read_private(RsaPrivateKeyMembers {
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

/// What the family refuses about how the key is written.
fn rsa(error: RsaErrors) -> ClassificationErrors {
    ClassificationErrors::Rsa(error)
}

fn public(n: &str, e: &str) -> Result<RsaPublicKey, ClassificationErrors> {
    read_public(n, e)
}

fn decoded(member: &str) -> Vec<u8> {
    base64url::decode(member).unwrap()
}

fn b64(bytes: &[u8]) -> String {
    base64url::encode(bytes)
}

/// `member` with a zero byte in front: the same number, another encoding.
fn zero_prefixed(member: &str) -> String {
    b64(&[&[0u8][..], &decoded(member)].concat())
}

#[test]
fn reads_the_public_key_of_rfc_7517() {
    let rsa = public(N, E).unwrap();

    assert_eq!(
        rsa.public_members().thumbprint_json(),
        format!(r#"{{"e":"AQAB","kty":"RSA","n":"{N}"}}"#)
    );
}

#[test]
fn reads_the_private_key_of_rfc_7517() {
    let rsa = Members::rfc().private().unwrap();

    assert_eq!(rsa.public(), public(N, E).unwrap());
}

#[test]
fn a_member_is_canonical_base64url() {
    let members = Members::rfc();

    for name in ["n", "e", "d", "p", "q", "dp", "dq", "qi"] {
        let value = members.get(name);

        for bad in [
            format!("{value}="),
            format!(" {value}"),
            format!("{value}*"),
        ] {
            let refused = if name == "n" || name == "e" {
                let (n, e) = if name == "n" {
                    (bad.as_str(), E)
                } else {
                    (N, bad.as_str())
                };

                public(n, e).err()
            } else {
                members.clone().with(name, bad.clone()).private().err()
            };

            assert_eq!(
                refused,
                Some(rsa(RsaErrors::InvalidEncoding(name))),
                "{name}: {bad}"
            );
        }
    }
}

#[test]
fn a_member_is_a_positive_integer_without_leading_zeros() {
    // RFC 7518 §2: one number, one encoding.
    let members = Members::rfc();

    for name in ["n", "e", "d", "p", "q", "dp", "dq", "qi"] {
        let value = members.get(name);

        for bad in [zero_prefixed(value), String::new(), b64(&[0])] {
            let refused = if name == "n" || name == "e" {
                let (n, e) = if name == "n" {
                    (bad.as_str(), E)
                } else {
                    (N, bad.as_str())
                };

                public(n, e).err()
            } else {
                members.clone().with(name, bad.clone()).private().err()
            };

            assert_eq!(
                refused,
                Some(rsa(RsaErrors::InvalidInteger(name))),
                "{name}: {bad}"
            );
        }
    }
}

#[test]
fn what_the_key_is_comes_through_as_its_kind() {
    // Every rule of the material is tested in keys: here, only that its refusal is not said as
    // one of how the JWK is written.
    assert_eq!(
        public(N, "Aw").err(),
        Some(ClassificationErrors::RsaKey(
            RsaKeyErrors::UnsupportedExponent
        ))
    );

    assert_eq!(
        Members::rfc().with("d", N.to_owned()).private().err(),
        Some(ClassificationErrors::RsaKey(RsaKeyErrors::KeyMismatch))
    );
}

#[test]
fn an_rsa_private_key_writes_the_members_of_rfc_7517_a_2() {
    let members = Members::rfc().private().unwrap().private_members().unwrap();

    assert_eq!(
        members.iter().collect::<Vec<_>>(),
        [
            ("d", D),
            ("dp", DP),
            ("dq", DQ),
            ("e", E),
            ("kty", "RSA"),
            ("n", N),
            ("p", P),
            ("q", Q),
            ("qi", QI),
        ]
    );
}
