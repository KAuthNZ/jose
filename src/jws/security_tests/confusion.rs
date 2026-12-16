use hmac::Hmac;

use sha2::Sha256;

use sha2::Sha384;

use sha2::Sha512;

use hmac::Mac as _;

use crate::jws::Jws;

use crate::key::Key;

use crate::jwk::Jwk;

use crate::base64url;

use crate::jwa::Hs256;

use crate::jwa::Hs384;

use crate::jwa::Hs512;

use crate::jwa::Ps256;

use crate::jwa::Ps384;

use crate::jwa::Ps512;

use crate::jwa::Rs256;

use crate::jwa::Rs384;

use crate::jwa::Rs512;

use hmac::KeyInit as _;

use crate::key::Secret;

use crate::key::Private;

use crate::jws::Verifier;

use super::support::Mode;

use crate::jws::AlgErrors;

use super::support::forge;

use super::support::es256;

use super::support::hs256;

use super::support::rs256;

use super::support::ed25519;

use crate::jws::CompactErrors;

use crate::jwa::SigningAlgorithm;

use super::support::rfc_7515_a_2;

use crate::jws::VerificationErrors;

use super::support::RFC_7515_A_1_SECRET;

use super::support::rfc_7515_a_2_member;

/// The public half of the P-256 key of RFC 7515 A.3.1 and of the Ed25519 key of RFC 8037 A.1:
/// what anyone has.
const ES256_X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";

const ES256_Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";

const ED25519_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

const ALG_MISMATCH: Option<VerificationErrors> = Some(VerificationErrors::AlgMismatch);

/// The public JWKs of the keys of support, as a JWKS publishes them.
fn es256_jwk() -> String {
    format!(r#"{{"kty":"EC","crv":"P-256","x":"{ES256_X}","y":"{ES256_Y}"}}"#)
}

fn ed25519_jwk() -> String {
    format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{ED25519_X}"}}"#)
}

fn rs256_jwk() -> String {
    format!(
        r#"{{"kty":"RSA","n":"{}","e":"{}"}}"#,
        rfc_7515_a_2_member("n"),
        rfc_7515_a_2_member("e")
    )
}

/// The private JWK of the key of RFC 7515 A.2, as who signs stores it.
fn rsa_private_jwk() -> String {
    let members = ["n", "e", "d", "p", "q", "dp", "dq", "qi"]
        .map(|name| format!(r#""{name}":"{}""#, rfc_7515_a_2_member(name)))
        .join(",");

    format!(r#"{{"kty":"RSA",{members}}}"#)
}

fn header(alg: &str) -> String {
    format!(r#"{{"alg":"{alg}"}}"#)
}

/// A compact JWS whose header says `alg`, with the HMAC an attacker makes of it with `secret`:
/// any secret of any length, since no rule of a key of this crate binds the attacker.
fn forge_hmac(alg: &str, secret: &[u8]) -> String {
    let input = format!("{}.eA", base64url::encode(header(alg).as_bytes()));

    let tag = match alg {
        "HS256" => Hmac::<Sha256>::new_from_slice(secret)
            .unwrap()
            .chain_update(&input)
            .finalize()
            .into_bytes()
            .to_vec(),

        "HS384" => Hmac::<Sha384>::new_from_slice(secret)
            .unwrap()
            .chain_update(&input)
            .finalize()
            .into_bytes()
            .to_vec(),

        _ => Hmac::<Sha512>::new_from_slice(secret)
            .unwrap()
            .chain_update(&input)
            .finalize()
            .into_bytes()
            .to_vec(),
    };

    format!("{input}.{}", base64url::encode(&tag))
}

/// Read as compact, then verified with `key`.
fn refusal<V>(token: &str, key: &V) -> Option<VerificationErrors>
where
    V: Verifier,
{
    Jws::verifier(token).compact().unwrap().verify(key).err()
}

/// The `None` of a token of `alg` verified by a key of `own`, the mismatch of any other.
fn expected(alg: &str, own: &str) -> Option<VerificationErrors> {
    if alg == own { None } else { ALG_MISMATCH }
}

/// McLean 2015, and jsonwebtoken CVE-2015-9235 and PyJWT CVE-2022-29217: the token says `HS*`
/// and is an HMAC whose secret is the public key, as its bytes or as the JWK a JWKS publishes.
/// The key of the verifier is public, so its alg is never one of HMAC.
#[test]
fn the_public_key_as_an_hmac_secret_does_not_work() {
    let rs256 = rs256().public();

    let es256 = es256().public();

    let ed25519 = ed25519().public();

    let n = base64url::decode(&rfc_7515_a_2_member("n")).unwrap();

    let xy = [ES256_X, ES256_Y].map(|coordinate| base64url::decode(coordinate).unwrap());

    let x = base64url::decode(ED25519_X).unwrap();

    for alg in ["HS256", "HS384", "HS512"] {
        for secret in [n.clone(), rs256_jwk().into_bytes()] {
            assert_eq!(
                refusal(&forge_hmac(alg, &secret), &rs256),
                ALG_MISMATCH,
                "{alg}"
            );
        }

        for secret in [xy.concat(), es256_jwk().into_bytes()] {
            assert_eq!(
                refusal(&forge_hmac(alg, &secret), &es256),
                ALG_MISMATCH,
                "{alg}"
            );
        }

        for secret in [x.clone(), ed25519_jwk().into_bytes()] {
            assert_eq!(
                refusal(&forge_hmac(alg, &secret), &ed25519),
                ALG_MISMATCH,
                "{alg}"
            );
        }
    }
}

/// The other way round: a token of each family of public keys, signed for real, checked with an
/// HMAC secret made of the JWK of its key, as a verifier that takes any key as a secret would.
#[test]
fn a_token_of_a_public_key_is_not_checked_as_an_hmac() {
    for (token, jwk) in [
        (Mode::Compact.sign(&rs256()), rs256_jwk()),
        (Mode::Compact.sign(&es256()), es256_jwk()),
        (Mode::Compact.sign(&ed25519()), ed25519_jwk()),
    ] {
        let secret = Key::<Secret<Hs256>>::from_bytes(jwk.as_bytes()).unwrap();

        assert_eq!(refusal(&token, &secret), ALG_MISMATCH, "{jwk}");
    }
}

/// RFC 8725 §3.1: the alg is the one of the key, and the token has to name it. A header that names
/// another alg of the family, signed by the real key under its own, is refused: a library that
/// took the alg of the key and never compared would verify it.
#[test]
fn a_header_that_names_another_alg_of_the_family_is_refused() {
    let hs256 = hs256();

    for alg in ["HS256", "HS384", "HS512"] {
        let token = forge(header(alg).as_bytes(), b"x", &hs256);

        assert_eq!(refusal(&token, &hs256), expected(alg, "HS256"), "{alg}");
    }

    let es256 = es256();

    for alg in ["ES256", "ES384", "ES512"] {
        let token = forge(header(alg).as_bytes(), b"x", &es256);

        assert_eq!(
            refusal(&token, &es256.public()),
            expected(alg, "ES256"),
            "{alg}"
        );
    }

    let rs256 = rs256();

    for alg in ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"] {
        let token = forge(header(alg).as_bytes(), b"x", &rs256);

        assert_eq!(
            refusal(&token, &rs256.public()),
            expected(alg, "RS256"),
            "{alg}"
        );
    }
}

/// RFC 8725 §2.1: one RSA key, or one secret, can sign under several algs. A token signed for real
/// under another of them, its header saying so, is refused: a library that took the alg from the
/// header would verify it with this very key.
#[test]
fn the_same_key_under_another_alg_is_refused() {
    let rsa = [
        ("RS256", Mode::Compact.sign(&rs256())),
        (
            "RS384",
            Mode::Compact.sign(&Key::<Private<Rs384>>::from_held(rfc_7515_a_2())),
        ),
        (
            "RS512",
            Mode::Compact.sign(&Key::<Private<Rs512>>::from_held(rfc_7515_a_2())),
        ),
        (
            "PS256",
            Mode::Compact.sign(&Key::<Private<Ps256>>::from_held(rfc_7515_a_2())),
        ),
        (
            "PS384",
            Mode::Compact.sign(&Key::<Private<Ps384>>::from_held(rfc_7515_a_2())),
        ),
        (
            "PS512",
            Mode::Compact.sign(&Key::<Private<Ps512>>::from_held(rfc_7515_a_2())),
        ),
    ];

    let rs256 = Key::<Private<Rs256>>::from_held(rfc_7515_a_2()).public();

    let ps256 = Key::<Private<Ps256>>::from_held(rfc_7515_a_2()).public();

    for (alg, token) in &rsa {
        assert_eq!(
            refusal(token, &rs256),
            expected(alg, "RS256"),
            "{alg} as RS256"
        );

        assert_eq!(
            refusal(token, &ps256),
            expected(alg, "PS256"),
            "{alg} as PS256"
        );
    }

    let secret = base64url::decode(RFC_7515_A_1_SECRET).unwrap();

    let hs256 = Key::<Secret<Hs256>>::from_bytes(&secret).unwrap();

    let hs384 = Key::<Secret<Hs384>>::from_bytes(&secret).unwrap();

    let hs512 = Key::<Secret<Hs512>>::from_bytes(&secret).unwrap();

    for (alg, token) in [
        ("HS256", Mode::Compact.sign(&hs256)),
        ("HS384", Mode::Compact.sign(&hs384)),
        ("HS512", Mode::Compact.sign(&hs512)),
    ] {
        assert_eq!(
            refusal(&token, &hs256),
            expected(alg, "HS256"),
            "{alg} as HS256"
        );

        assert_eq!(
            refusal(&token, &hs384),
            expected(alg, "HS384"),
            "{alg} as HS384"
        );

        assert_eq!(
            refusal(&token, &hs512),
            expected(alg, "HS512"),
            "{alg} as HS512"
        );
    }
}

/// As above, with keys bound at run time, the alg each was bound to coming from configuration: a
/// key signs under the alg of its bind, and verifies only a token of that alg (RFC 8725 §3.1). The
/// RSA key and the secret bound to RS256 and HS256 sign; bound to PS256 and HS384 by who verifies,
/// they refuse what they signed.
#[test]
fn a_key_bound_at_run_time_signs_and_verifies_only_under_the_alg_of_its_bind() {
    let signer = Jwk::read_private(rsa_private_jwk().as_bytes())
        .unwrap()
        .bind_expected(SigningAlgorithm::Rs256)
        .unwrap();

    let token = Mode::Compact.sign(&signer);

    let public = |alg| {
        Jwk::read_public(rs256_jwk().as_bytes())
            .unwrap()
            .bind_expected(alg)
            .unwrap()
    };

    assert_eq!(refusal(&token, &public(SigningAlgorithm::Rs256)), None);

    assert_eq!(
        refusal(&token, &public(SigningAlgorithm::Ps256)),
        ALG_MISMATCH
    );

    let secret = format!(r#"{{"kty":"oct","k":"{RFC_7515_A_1_SECRET}"}}"#);

    let bound = |alg| {
        Jwk::read_secret(secret.as_bytes())
            .unwrap()
            .bind_expected(alg)
            .unwrap()
    };

    let token = Mode::Compact.sign(&bound(SigningAlgorithm::Hs256));

    assert_eq!(refusal(&token, &bound(SigningAlgorithm::Hs256)), None);

    assert_eq!(
        refusal(&token, &bound(SigningAlgorithm::Hs384)),
        ALG_MISMATCH
    );
}

/// RFC 8037 §3.1: `EdDSA` names no curve, the key does. This library reads it as Ed25519 and
/// nothing else: `Ed448` is read as itself, another alg the key of Ed25519 refuses, and other
/// spellings are no alg it knows.
#[test]
fn eddsa_is_read_as_ed25519_and_nothing_else() {
    let key = ed25519();

    let jws = Jws::verifier(&forge(br#"{"alg":"EdDSA"}"#, b"x", &key))
        .compact()
        .unwrap()
        .verify(&key.public())
        .unwrap();

    assert_eq!(jws.header().alg(), SigningAlgorithm::Ed25519);

    assert_eq!(
        refusal(&forge(br#"{"alg":"Ed448"}"#, b"x", &key), &key.public()),
        ALG_MISMATCH
    );

    for alg in ["eddsa", "EDDSA", "ed25519", "ED25519"] {
        assert_eq!(
            Jws::verifier(&forge(header(alg).as_bytes(), b"x", &key))
                .compact()
                .err(),
            Some(CompactErrors::Alg(AlgErrors::Unsupported)),
            "{alg}"
        );
    }
}
