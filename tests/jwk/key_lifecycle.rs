//! A tenant's key, from its rotation to the two sides that use it, through the public API only:
//! the algorithm is chosen at run time, from configuration, as an authorization server does.

use std::error::Error;

use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::key::Secret;

use kauthnz_jose::key::Private;

use kauthnz_jose::jwk::BindErrors;

use kauthnz_jose::key::RsaModulus;

use kauthnz_jose::jwk::AnyBoundPrivate;

use kauthnz_jose::jwa::SigningAlgorithm;

/// Rotated: its public JWK published, its private one stored. Then read back by who signs, from
/// what was stored, and by who verifies, from what was published: the same key on both sides.
fn rotated_then_read_back(jwk: AnyBoundPrivate) -> Result<(), Box<dyn Error>> {
    let alg = jwk.alg();

    let kid = jwk.kid().map(str::to_owned);

    let thumbprint = jwk.thumbprint();

    let published = jwk.to_public_json();

    let stored = jwk.into_private_json()?;

    assert_eq!(kid, Some(thumbprint.to_string()));

    let signer = Jwk::read_private(stored.as_bytes())?.bind_expected(alg)?;

    assert_eq!(signer.alg(), alg);

    assert_eq!(signer.kid().map(str::to_owned), kid);

    assert_eq!(signer.thumbprint(), thumbprint);

    assert_eq!(signer.to_public_json(), published);

    let verifier = Jwk::read_public(published.as_bytes())?.bind_expected(alg)?;

    assert_eq!(verifier.alg(), alg);

    assert_eq!(verifier.kid().map(str::to_owned), kid);

    assert_eq!(verifier.thumbprint(), thumbprint);

    assert_eq!(signer.into_private_json()?.as_str(), stored.as_str());

    Ok(())
}

#[test]
fn an_ec_or_ed25519_key_goes_from_its_rotation_to_who_signs_and_who_verifies()
-> Result<(), Box<dyn Error>> {
    for alg in [
        SigningAlgorithm::Es256,
        SigningAlgorithm::Es384,
        SigningAlgorithm::Es512,
        SigningAlgorithm::Ed25519,
    ] {
        rotated_then_read_back(Jwk::<Private>::generate_expected(alg)?)?;
    }

    Ok(())
}

#[test]
fn an_rsa_key_goes_from_its_rotation_to_who_signs_and_who_verifies() -> Result<(), Box<dyn Error>> {
    let jwk = Jwk::<Private>::generate_rsa_expected(SigningAlgorithm::Rs256, RsaModulus::Bits2048)?;

    rotated_then_read_back(jwk)
}

#[test]
fn an_hmac_secret_goes_from_its_rotation_back_to_who_signs() -> Result<(), Box<dyn Error>> {
    for alg in [
        SigningAlgorithm::Hs256,
        SigningAlgorithm::Hs384,
        SigningAlgorithm::Hs512,
    ] {
        let jwk = Jwk::<Secret>::generate_expected(alg)?;

        let kid = jwk.kid().map(str::to_owned);

        let stored = jwk.into_private_json()?;

        let signer = Jwk::read_secret(stored.as_bytes())?.bind_expected(alg)?;

        assert_eq!(signer.alg(), alg);

        assert_eq!(signer.kid().map(str::to_owned), kid);

        assert_eq!(signer.into_private_json()?.as_str(), stored.as_str());
    }

    Ok(())
}

#[test]
fn a_key_stored_for_one_alg_is_not_read_back_for_another() -> Result<(), Box<dyn Error>> {
    // Another curve: the key itself can't be one of ES384.
    let stored = Jwk::<Private>::generate_expected(SigningAlgorithm::Es256)?.into_private_json()?;

    let refused = Jwk::read_private(stored.as_bytes())?.bind_expected(SigningAlgorithm::Es384);

    assert_eq!(refused.err(), Some(BindErrors::NotACandidate));

    // The same RSA key could be one of PS256: what refuses it is the alg it was stored with.
    let stored =
        Jwk::<Private>::generate_rsa_expected(SigningAlgorithm::Rs256, RsaModulus::Bits2048)?
            .into_private_json()?;

    let refused = Jwk::read_private(stored.as_bytes())?.bind_expected(SigningAlgorithm::Ps256);

    assert_eq!(refused.err(), Some(BindErrors::NotACandidate));

    assert!(
        Jwk::read_private(stored.as_bytes())?
            .bind_expected(SigningAlgorithm::Rs256)
            .is_ok()
    );

    Ok(())
}
