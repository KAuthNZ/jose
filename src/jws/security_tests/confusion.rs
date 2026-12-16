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

use crate::jwa::Rs384;

use crate::jwa::Rs512;

#[cfg(feature = "ml-dsa")]
use crate::jwa::MlDsa44;

use hmac::KeyInit as _;

use crate::key::Secret;

use crate::jws::Signer;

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

use crate::jwk::AnyBoundPublic;

use crate::jwk::AnyBoundSecret;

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

/// The public JWK `jwk` bound at run time to `alg`, as who verifies binds a key of a JWKS.
fn bound_public(jwk: &str, alg: SigningAlgorithm) -> AnyBoundPublic {
    Jwk::read_public(jwk.as_bytes())
        .unwrap()
        .bind_expected(alg)
        .unwrap()
}

/// `secret` as the `k` of a JWK, bound at run time to `alg`.
fn bound_secret(secret: &[u8], alg: SigningAlgorithm) -> AnyBoundSecret {
    let jwk = format!(r#"{{"kty":"oct","k":"{}"}}"#, base64url::encode(secret));

    Jwk::read_secret(jwk.as_bytes())
        .unwrap()
        .bind_expected(alg)
        .unwrap()
}

/// The HMAC of `alg` an attacker makes of `input` with `secret`: any secret of any length, since
/// no rule of a key of this crate binds the attacker.
fn hmac(alg: &str, secret: &[u8], input: &[u8]) -> Vec<u8> {
    match alg {
        "HS256" => Hmac::<Sha256>::new_from_slice(secret)
            .unwrap()
            .chain_update(input)
            .finalize()
            .into_bytes()
            .to_vec(),

        "HS384" => Hmac::<Sha384>::new_from_slice(secret)
            .unwrap()
            .chain_update(input)
            .finalize()
            .into_bytes()
            .to_vec(),

        _ => Hmac::<Sha512>::new_from_slice(secret)
            .unwrap()
            .chain_update(input)
            .finalize()
            .into_bytes()
            .to_vec(),
    }
}

/// In every mode and under every HS*, a token whose HMAC is keyed by one of `secrets`: refused by
/// `verifier` for its alg alone, whatever the secret.
fn refuses_every_hmac<V>(verifier: &V, secrets: &[Vec<u8>])
where
    V: Verifier,
{
    for mode in Mode::ALL {
        for alg in ["HS256", "HS384", "HS512"] {
            for secret in secrets {
                let token = mode.forged(alg, |input| hmac(alg, secret, input));

                assert_eq!(
                    mode.refusal(&token, verifier),
                    ALG_MISMATCH,
                    "{mode:?} {alg}"
                );
            }
        }
    }
}

/// The `None` of a token of `alg` verified by a key of `own`, the mismatch of any other.
fn expected(alg: &str, own: &str) -> Option<VerificationErrors> {
    if alg == own { None } else { ALG_MISMATCH }
}

/// McLean 2015, and jsonwebtoken CVE-2015-9235 and PyJWT CVE-2022-29217: the token says `HS*`
/// and is an HMAC whose secret is the public key, as its bytes or as the JWK a JWKS publishes.
/// The key of the verifier is public, so its alg is never one of HMAC: in every mode, the key typed
/// or bound at run time.
#[test]
fn the_public_key_as_an_hmac_secret_does_not_work() {
    let n = base64url::decode(&rfc_7515_a_2_member("n")).unwrap();

    let xy = [ES256_X, ES256_Y].map(|coordinate| base64url::decode(coordinate).unwrap());

    let x = base64url::decode(ED25519_X).unwrap();

    let rsa = [n, rs256_jwk().into_bytes()];

    let ec = [xy.concat(), es256_jwk().into_bytes()];

    let okp = [x, ed25519_jwk().into_bytes()];

    refuses_every_hmac(&rs256().public(), &rsa);

    refuses_every_hmac(&es256().public(), &ec);

    refuses_every_hmac(&ed25519().public(), &okp);

    refuses_every_hmac(&bound_public(&rs256_jwk(), SigningAlgorithm::Rs256), &rsa);

    refuses_every_hmac(&bound_public(&es256_jwk(), SigningAlgorithm::Es256), &ec);

    refuses_every_hmac(
        &bound_public(&ed25519_jwk(), SigningAlgorithm::Ed25519),
        &okp,
    );
}

/// The other way round: a token of each family of public keys, signed for real, checked with an
/// HMAC secret made of the JWK of its key, as a verifier that takes any key as a secret would: in
/// every mode, the secret typed or bound at run time.
#[test]
fn a_token_of_a_public_key_is_not_checked_as_an_hmac() {
    let (rs256, es256, ed25519) = (rs256(), es256(), ed25519());

    for mode in Mode::ALL {
        for (token, jwk) in [
            (mode.sign(&rs256), rs256_jwk()),
            (mode.sign(&es256), es256_jwk()),
            (mode.sign(&ed25519), ed25519_jwk()),
        ] {
            let typed = Key::<Secret<Hs256>>::from_bytes(jwk.as_bytes()).unwrap();

            let bound = bound_secret(jwk.as_bytes(), SigningAlgorithm::Hs256);

            assert_eq!(mode.refusal(&token, &typed), ALG_MISMATCH, "{mode:?} {jwk}");

            assert_eq!(mode.refusal(&token, &bound), ALG_MISMATCH, "{mode:?} {jwk}");
        }
    }
}

/// RFC 8725 §3.1: the alg is the one of the key, and the token has to name it. A header that names
/// another alg of the family, signed by the real key under its own, is refused in every mode: a
/// library that took the alg of the key and never compared would verify it. ES256K signs as ES256
/// does, R‖S of 64 bytes, over another curve (RFC 8812 §3.2).
#[test]
fn a_header_that_names_another_alg_of_the_family_is_refused() {
    let (hs256, es256, rs256) = (hs256(), es256(), rs256());

    #[cfg(feature = "ml-dsa")]
    let ml_dsa_44 = Key::<Private<MlDsa44>>::generate().unwrap();

    for mode in Mode::ALL {
        for alg in ["HS256", "HS384", "HS512"] {
            let token = mode.forged(alg, |input| hs256.sign(input).unwrap());

            assert_eq!(
                mode.refusal(&token, &hs256),
                expected(alg, "HS256"),
                "{mode:?} {alg}"
            );
        }

        for alg in ["ES256", "ES256K", "ES384", "ES512"] {
            let token = mode.forged(alg, |input| es256.sign(input).unwrap());

            assert_eq!(
                mode.refusal(&token, &es256.public()),
                expected(alg, "ES256"),
                "{mode:?} {alg}"
            );
        }

        for alg in ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"] {
            let token = mode.forged(alg, |input| rs256.sign(input).unwrap());

            assert_eq!(
                mode.refusal(&token, &rs256.public()),
                expected(alg, "RS256"),
                "{mode:?} {alg}"
            );
        }

        #[cfg(feature = "ml-dsa")]
        for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
            let token = mode.forged(alg, |input| ml_dsa_44.sign(input).unwrap());

            assert_eq!(
                mode.refusal(&token, &ml_dsa_44.public()),
                expected(alg, "ML-DSA-44"),
                "{mode:?} {alg}"
            );
        }
    }
}

/// RFC 8725 §2.1: one RSA key, or one secret, can sign under several algs. A token signed for real
/// under another of them, its header saying so, is refused in every mode: a library that took the
/// alg from the header would verify it with this very key.
#[test]
fn the_same_key_under_another_alg_is_refused() {
    let rs384 = Key::<Private<Rs384>>::from_held(rfc_7515_a_2());

    let rs512 = Key::<Private<Rs512>>::from_held(rfc_7515_a_2());

    let ps256 = Key::<Private<Ps256>>::from_held(rfc_7515_a_2());

    let ps384 = Key::<Private<Ps384>>::from_held(rfc_7515_a_2());

    let ps512 = Key::<Private<Ps512>>::from_held(rfc_7515_a_2());

    let rs256 = rs256();

    let secret = base64url::decode(RFC_7515_A_1_SECRET).unwrap();

    let hs256 = Key::<Secret<Hs256>>::from_bytes(&secret).unwrap();

    let hs384 = Key::<Secret<Hs384>>::from_bytes(&secret).unwrap();

    let hs512 = Key::<Secret<Hs512>>::from_bytes(&secret).unwrap();

    for mode in Mode::ALL {
        for (alg, token) in [
            ("RS256", mode.sign(&rs256)),
            ("RS384", mode.sign(&rs384)),
            ("RS512", mode.sign(&rs512)),
            ("PS256", mode.sign(&ps256)),
            ("PS384", mode.sign(&ps384)),
            ("PS512", mode.sign(&ps512)),
        ] {
            assert_eq!(
                mode.refusal(&token, &rs256.public()),
                expected(alg, "RS256"),
                "{mode:?} {alg} as RS256"
            );

            assert_eq!(
                mode.refusal(&token, &ps256.public()),
                expected(alg, "PS256"),
                "{mode:?} {alg} as PS256"
            );
        }

        for (alg, token) in [
            ("HS256", mode.sign(&hs256)),
            ("HS384", mode.sign(&hs384)),
            ("HS512", mode.sign(&hs512)),
        ] {
            assert_eq!(
                mode.refusal(&token, &hs256),
                expected(alg, "HS256"),
                "{mode:?} {alg} as HS256"
            );

            assert_eq!(
                mode.refusal(&token, &hs384),
                expected(alg, "HS384"),
                "{mode:?} {alg} as HS384"
            );

            assert_eq!(
                mode.refusal(&token, &hs512),
                expected(alg, "HS512"),
                "{mode:?} {alg} as HS512"
            );
        }
    }
}

/// As above, with keys bound at run time, the alg each was bound to coming from configuration: a
/// key signs under the alg of its bind, and verifies only a token of that alg (RFC 8725 §3.1). The
/// RSA key and the secret bound to RS256 and HS256 sign; bound to PS256 and HS384 by who verifies,
/// they refuse what they signed, in every mode.
#[test]
fn a_key_bound_at_run_time_signs_and_verifies_only_under_the_alg_of_its_bind() {
    let signer = Jwk::read_private(rsa_private_jwk().as_bytes())
        .unwrap()
        .bind_expected(SigningAlgorithm::Rs256)
        .unwrap();

    let secret = base64url::decode(RFC_7515_A_1_SECRET).unwrap();

    for mode in Mode::ALL {
        let token = mode.sign(&signer);

        let public = |alg| bound_public(&rs256_jwk(), alg);

        assert_eq!(
            mode.refusal(&token, &public(SigningAlgorithm::Rs256)),
            None,
            "{mode:?}"
        );

        assert_eq!(
            mode.refusal(&token, &public(SigningAlgorithm::Ps256)),
            ALG_MISMATCH,
            "{mode:?}"
        );

        let token = mode.sign(&bound_secret(&secret, SigningAlgorithm::Hs256));

        assert_eq!(
            mode.refusal(&token, &bound_secret(&secret, SigningAlgorithm::Hs256)),
            None,
            "{mode:?}"
        );

        assert_eq!(
            mode.refusal(&token, &bound_secret(&secret, SigningAlgorithm::Hs384)),
            ALG_MISMATCH,
            "{mode:?}"
        );
    }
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
        Mode::Compact.refusal(&forge(br#"{"alg":"Ed448"}"#, b"x", &key), &key.public()),
        ALG_MISMATCH
    );

    for alg in ["eddsa", "EDDSA", "ed25519", "ED25519"] {
        assert_eq!(
            Jws::verifier(&forge(Mode::Compact.header(alg).as_bytes(), b"x", &key))
                .compact()
                .err(),
            Some(CompactErrors::Alg(AlgErrors::Unsupported)),
            "{alg}"
        );
    }
}
