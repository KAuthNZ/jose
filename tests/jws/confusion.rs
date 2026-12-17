use hmac::Hmac;

use sha2::Sha256;

use sha2::Sha384;

use sha2::Sha512;

use hmac::Mac as _;

use super::base64url;

use std::error::Error;

use hmac::KeyInit as _;

use super::support::Mode;

use super::support::forge;

use super::support::es256;

use super::support::hs256;

use super::support::rs256;

use kauthnz_jose::jws::Jws;

use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::key::Key;

use super::support::ES256_X;

use super::support::ES256_Y;

use super::support::ed25519;

use kauthnz_jose::jwa::Es256;

use kauthnz_jose::jwa::Hs256;

use kauthnz_jose::jwa::Hs384;

use kauthnz_jose::jwa::Hs512;

use kauthnz_jose::jwa::Ps256;

use kauthnz_jose::jwa::Ps384;

use kauthnz_jose::jwa::Ps512;

use kauthnz_jose::jwa::Rs256;

use kauthnz_jose::jwa::Rs384;

use kauthnz_jose::jwa::Rs512;

use super::support::ED25519_X;

use kauthnz_jose::key::Secret;

use kauthnz_jose::jws::Signer;

use kauthnz_jose::jwa::Ed25519;

#[cfg(feature = "ml-dsa")]
use kauthnz_jose::jwa::MlDsa44;

#[cfg(feature = "ml-dsa")]
use kauthnz_jose::key::Private;

use kauthnz_jose::jws::Verifier;

use kauthnz_jose::jws::AlgErrors;

use super::support::rfc_7515_a_2;

use kauthnz_jose::jws::CompactErrors;

use kauthnz_jose::jwk::AnyBoundPublic;

use kauthnz_jose::jwk::AnyBoundSecret;

use super::support::RFC_7515_A_1_SECRET;

use super::support::rfc_7515_a_2_member;

use kauthnz_jose::jwa::SigningAlgorithm;

use kauthnz_jose::jws::VerificationErrors;

const ALG_MISMATCH: Option<VerificationErrors> = Some(VerificationErrors::AlgMismatch);

/// The public JWKs of the keys of support, as a JWKS publishes them.
fn es256_jwk() -> String {
    format!(r#"{{"kty":"EC","crv":"P-256","x":"{ES256_X}","y":"{ES256_Y}"}}"#)
}

fn ed25519_jwk() -> String {
    format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{ED25519_X}"}}"#)
}

fn rs256_jwk() -> Result<String, Box<dyn Error>> {
    Ok(format!(
        r#"{{"kty":"RSA","n":"{}","e":"{}"}}"#,
        rfc_7515_a_2_member("n")?,
        rfc_7515_a_2_member("e")?
    ))
}

/// The public JWK `jwk` bound at run time to `alg`, as who verifies binds a key of a JWKS.
fn bound_public(jwk: &str, alg: SigningAlgorithm) -> Result<AnyBoundPublic, Box<dyn Error>> {
    Ok(Jwk::read_public(jwk.as_bytes())?.bind_expected(alg)?)
}

/// `secret` as the `k` of a JWK, bound at run time to `alg`.
fn bound_secret(secret: &[u8], alg: SigningAlgorithm) -> Result<AnyBoundSecret, Box<dyn Error>> {
    let jwk = format!(r#"{{"kty":"oct","k":"{}"}}"#, base64url::encode(secret));

    Ok(Jwk::read_secret(jwk.as_bytes())?.bind_expected(alg)?)
}

/// `secret` as the `k` of a JWK, bound by its type to HS256.
fn typed_secret(secret: &[u8]) -> Result<Jwk<Secret<Hs256>>, Box<dyn Error>> {
    let jwk = format!(r#"{{"kty":"oct","k":"{}"}}"#, base64url::encode(secret));

    Ok(Jwk::read_secret(jwk.as_bytes())?.bind::<Hs256>()?)
}

/// The HMAC of `alg` an attacker makes of `input` with `secret`: any secret of any length, since
/// no rule of a key of this crate binds the attacker.
fn hmac(alg: &str, secret: &[u8], input: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(match alg {
        "HS256" => Hmac::<Sha256>::new_from_slice(secret)?
            .chain_update(input)
            .finalize()
            .into_bytes()
            .to_vec(),

        "HS384" => Hmac::<Sha384>::new_from_slice(secret)?
            .chain_update(input)
            .finalize()
            .into_bytes()
            .to_vec(),

        _ => Hmac::<Sha512>::new_from_slice(secret)?
            .chain_update(input)
            .finalize()
            .into_bytes()
            .to_vec(),
    })
}

/// In every mode and under every HS*, a token whose HMAC is keyed by one of `secrets`: refused by
/// `verifier` for its alg alone, whatever the secret.
fn refuses_every_hmac<V>(verifier: &V, secrets: &[Vec<u8>]) -> Result<(), Box<dyn Error>>
where
    V: Verifier,
{
    for mode in Mode::ALL {
        for alg in ["HS256", "HS384", "HS512"] {
            for secret in secrets {
                let token = mode.forged(alg, |input| hmac(alg, secret, input))?;

                assert_eq!(
                    mode.refusal(&token, verifier)?,
                    ALG_MISMATCH,
                    "{mode:?} {alg}"
                );
            }
        }
    }

    Ok(())
}

/// The `None` of a token of `alg` verified by a key of `own`, the mismatch of any other.
fn expected(alg: &str, own: &str) -> Option<VerificationErrors> {
    if alg == own { None } else { ALG_MISMATCH }
}

/// McLean 2015, and jsonwebtoken CVE-2015-9235 and PyJWT CVE-2022-29217: the token says `HS*`
/// and is an HMAC whose secret is the public key, as its bytes or as the JWK a JWKS publishes.
/// The key of the verifier is public, so its alg is never one of HMAC: in every mode, the key typed,
/// in a JWK bound by its type or bound at run time.
#[test]
fn the_public_key_as_an_hmac_secret_does_not_work() -> Result<(), Box<dyn Error>> {
    let n = base64url::decode(&rfc_7515_a_2_member("n")?)?;

    let xy = [base64url::decode(ES256_X)?, base64url::decode(ES256_Y)?];

    let x = base64url::decode(ED25519_X)?;

    let rsa = [n, rs256_jwk()?.into_bytes()];

    let ec = [xy.concat(), es256_jwk().into_bytes()];

    let okp = [x, ed25519_jwk().into_bytes()];

    refuses_every_hmac(&rs256()?.public(), &rsa)?;

    refuses_every_hmac(&es256()?.public(), &ec)?;

    refuses_every_hmac(&ed25519()?.public(), &okp)?;

    refuses_every_hmac(
        &Jwk::read_public(rs256_jwk()?.as_bytes())?.bind::<Rs256>()?,
        &rsa,
    )?;

    refuses_every_hmac(
        &Jwk::read_public(es256_jwk().as_bytes())?.bind::<Es256>()?,
        &ec,
    )?;

    refuses_every_hmac(
        &Jwk::read_public(ed25519_jwk().as_bytes())?.bind::<Ed25519>()?,
        &okp,
    )?;

    refuses_every_hmac(&bound_public(&rs256_jwk()?, SigningAlgorithm::Rs256)?, &rsa)?;

    refuses_every_hmac(&bound_public(&es256_jwk(), SigningAlgorithm::Es256)?, &ec)?;

    refuses_every_hmac(
        &bound_public(&ed25519_jwk(), SigningAlgorithm::Ed25519)?,
        &okp,
    )
}

/// The other way round: a token of each family of public keys, signed for real, checked with an
/// HMAC secret made of the JWK of its key, as a verifier that takes any key as a secret would: in
/// every mode, the secret typed, in a JWK bound by its type or bound at run time.
#[test]
fn a_token_of_a_public_key_is_not_checked_as_an_hmac() -> Result<(), Box<dyn Error>> {
    let (rs256, es256, ed25519) = (rs256()?, es256()?, ed25519()?);

    let rsa_jwk = rs256_jwk()?;

    for mode in Mode::ALL {
        for (token, jwk) in [
            (mode.sign(&rs256)?, rsa_jwk.clone()),
            (mode.sign(&es256)?, es256_jwk()),
            (mode.sign(&ed25519)?, ed25519_jwk()),
        ] {
            let typed = Key::<Secret<Hs256>>::from_bytes(jwk.as_bytes())?;

            let typed_jwk = typed_secret(jwk.as_bytes())?;

            let bound = bound_secret(jwk.as_bytes(), SigningAlgorithm::Hs256)?;

            assert_eq!(
                mode.refusal(&token, &typed)?,
                ALG_MISMATCH,
                "{mode:?} {jwk}"
            );

            assert_eq!(
                mode.refusal(&token, &typed_jwk)?,
                ALG_MISMATCH,
                "{mode:?} {jwk}"
            );

            assert_eq!(
                mode.refusal(&token, &bound)?,
                ALG_MISMATCH,
                "{mode:?} {jwk}"
            );
        }
    }

    Ok(())
}

/// RFC 8725 §3.1: the alg is the one of the key, and the token has to name it. A header that names
/// another alg of the family, signed by the real key under its own, is refused in every mode: a
/// library that took the alg of the key and never compared would verify it. ES256K signs as ES256
/// does, R‖S of 64 bytes, over another curve (RFC 8812 §3.2).
#[test]
fn a_header_that_names_another_alg_of_the_family_is_refused() -> Result<(), Box<dyn Error>> {
    let (hs256, es256, rs256) = (hs256()?, es256()?, rs256()?);

    #[cfg(feature = "ml-dsa")]
    let ml_dsa_44 = Key::<Private<MlDsa44>>::generate()?;

    for mode in Mode::ALL {
        for alg in ["HS256", "HS384", "HS512"] {
            let token = mode.forged(alg, |input| Ok(hs256.sign(input)?))?;

            assert_eq!(
                mode.refusal(&token, &hs256)?,
                expected(alg, "HS256"),
                "{mode:?} {alg}"
            );
        }

        for alg in ["ES256", "ES256K", "ES384", "ES512"] {
            let token = mode.forged(alg, |input| Ok(es256.sign(input)?))?;

            assert_eq!(
                mode.refusal(&token, &es256.public())?,
                expected(alg, "ES256"),
                "{mode:?} {alg}"
            );
        }

        for alg in ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"] {
            let token = mode.forged(alg, |input| Ok(rs256.sign(input)?))?;

            assert_eq!(
                mode.refusal(&token, &rs256.public())?,
                expected(alg, "RS256"),
                "{mode:?} {alg}"
            );
        }

        #[cfg(feature = "ml-dsa")]
        for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
            let token = mode.forged(alg, |input| Ok(ml_dsa_44.sign(input)?))?;

            assert_eq!(
                mode.refusal(&token, &ml_dsa_44.public())?,
                expected(alg, "ML-DSA-44"),
                "{mode:?} {alg}"
            );
        }
    }

    Ok(())
}

/// RFC 8725 §2.1: one RSA key, or one secret, can sign under several algs. A token signed for real
/// under another of them, its header saying so, is refused in every mode: a library that took the
/// alg from the header would verify it with this very key.
#[test]
fn the_same_key_under_another_alg_is_refused() -> Result<(), Box<dyn Error>> {
    let rs256 = rs256()?;

    let rs384 = rfc_7515_a_2()?.bind::<Rs384>()?.key().duplicate();

    let rs512 = rfc_7515_a_2()?.bind::<Rs512>()?.key().duplicate();

    let ps256 = rfc_7515_a_2()?.bind::<Ps256>()?.key().duplicate();

    let ps384 = rfc_7515_a_2()?.bind::<Ps384>()?.key().duplicate();

    let ps512 = rfc_7515_a_2()?.bind::<Ps512>()?.key().duplicate();

    let secret = base64url::decode(RFC_7515_A_1_SECRET)?;

    let hs256 = Key::<Secret<Hs256>>::from_bytes(&secret)?;

    let hs384 = Key::<Secret<Hs384>>::from_bytes(&secret)?;

    let hs512 = Key::<Secret<Hs512>>::from_bytes(&secret)?;

    for mode in Mode::ALL {
        for (alg, token) in [
            ("RS256", mode.sign(&rs256)?),
            ("RS384", mode.sign(&rs384)?),
            ("RS512", mode.sign(&rs512)?),
            ("PS256", mode.sign(&ps256)?),
            ("PS384", mode.sign(&ps384)?),
            ("PS512", mode.sign(&ps512)?),
        ] {
            assert_eq!(
                mode.refusal(&token, &rs256.public())?,
                expected(alg, "RS256"),
                "{mode:?} {alg} as RS256"
            );

            assert_eq!(
                mode.refusal(&token, &ps256.public())?,
                expected(alg, "PS256"),
                "{mode:?} {alg} as PS256"
            );
        }

        for (alg, token) in [
            ("HS256", mode.sign(&hs256)?),
            ("HS384", mode.sign(&hs384)?),
            ("HS512", mode.sign(&hs512)?),
        ] {
            assert_eq!(
                mode.refusal(&token, &hs256)?,
                expected(alg, "HS256"),
                "{mode:?} {alg} as HS256"
            );

            assert_eq!(
                mode.refusal(&token, &hs384)?,
                expected(alg, "HS384"),
                "{mode:?} {alg} as HS384"
            );

            assert_eq!(
                mode.refusal(&token, &hs512)?,
                expected(alg, "HS512"),
                "{mode:?} {alg} as HS512"
            );
        }
    }

    Ok(())
}

/// As above, with keys bound at run time, the alg each was bound to coming from configuration: a
/// key signs under the alg of its bind, and verifies only a token of that alg (RFC 8725 §3.1). The
/// RSA key and the secret bound to RS256 and HS256 sign; bound to PS256 and HS384 by who verifies,
/// they refuse what they signed, in every mode.
#[test]
fn a_key_bound_at_run_time_signs_and_verifies_only_under_the_alg_of_its_bind()
-> Result<(), Box<dyn Error>> {
    let signer = rfc_7515_a_2()?.bind_expected(SigningAlgorithm::Rs256)?;

    let rsa_jwk = rs256_jwk()?;

    let secret = base64url::decode(RFC_7515_A_1_SECRET)?;

    for mode in Mode::ALL {
        let token = mode.sign(&signer)?;

        assert_eq!(
            mode.refusal(&token, &bound_public(&rsa_jwk, SigningAlgorithm::Rs256)?)?,
            None,
            "{mode:?}"
        );

        assert_eq!(
            mode.refusal(&token, &bound_public(&rsa_jwk, SigningAlgorithm::Ps256)?)?,
            ALG_MISMATCH,
            "{mode:?}"
        );

        let token = mode.sign(&bound_secret(&secret, SigningAlgorithm::Hs256)?)?;

        assert_eq!(
            mode.refusal(&token, &bound_secret(&secret, SigningAlgorithm::Hs256)?)?,
            None,
            "{mode:?}"
        );

        assert_eq!(
            mode.refusal(&token, &bound_secret(&secret, SigningAlgorithm::Hs384)?)?,
            ALG_MISMATCH,
            "{mode:?}"
        );
    }

    Ok(())
}

/// RFC 8037 §3.1: `EdDSA` names no curve, the key does. This library reads it as Ed25519 and
/// nothing else: `Ed448` is read as itself, another alg the key of Ed25519 refuses, and other
/// spellings are no alg it knows.
#[test]
fn eddsa_is_read_as_ed25519_and_nothing_else() -> Result<(), Box<dyn Error>> {
    let key = ed25519()?;

    let jws = Jws::verifier(&forge(br#"{"alg":"EdDSA"}"#, b"x", &key)?)
        .compact()?
        .verify(&key.public())?;

    assert_eq!(jws.header().alg(), SigningAlgorithm::Ed25519);

    assert_eq!(
        Mode::Compact.refusal(&forge(br#"{"alg":"Ed448"}"#, b"x", &key)?, &key.public())?,
        ALG_MISMATCH
    );

    for alg in ["eddsa", "EDDSA", "ed25519", "ED25519"] {
        assert_eq!(
            Jws::verifier(&forge(Mode::Compact.header(alg).as_bytes(), b"x", &key)?)
                .compact()
                .err(),
            Some(CompactErrors::Alg(AlgErrors::Unsupported)),
            "{alg}"
        );
    }

    Ok(())
}
