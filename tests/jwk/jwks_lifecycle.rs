//! A tenant's JWK Set, from the keys it publishes to who verifies with them, through the public
//! API only: published by the authorization server, read at its `jwks_uri` by a relying party,
//! each key taken out by the `kid` of a token and bound to the algorithm it expects.

use serde_json::json;

use std::error::Error;

use serde_json::Value;

use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::key::Public;

use kauthnz_jose::jwk::JwkSet;

use kauthnz_jose::key::Private;

use kauthnz_jose::jwk::GetErrors;

use kauthnz_jose::key::RsaModulus;

use kauthnz_jose::jwk::JwkSetErrors;

use kauthnz_jose::jwk::AnyBoundPrivate;

use kauthnz_jose::jwa::SigningAlgorithm;

fn generated(alg: SigningAlgorithm) -> Result<AnyBoundPrivate, Box<dyn Error>> {
    Ok(Jwk::<Private>::generate_expected(alg)?)
}

/// Who verifies takes each signer's key out of the set by its `kid`, as from the header of one of
/// its tokens, and binds it to the algorithm it expects of it: the same key as the signer's.
fn each_signer_found_in<'a, S>(set: &JwkSet<Public>, signers: S) -> Result<(), Box<dyn Error>>
where
    S: IntoIterator<Item = &'a AnyBoundPrivate>,
{
    for signer in signers {
        let verifier = set.get(signer.kid())?.bind_expected(signer.alg())?;

        assert_eq!(verifier.thumbprint(), signer.thumbprint());
    }

    Ok(())
}

#[test]
fn a_tenants_keys_of_three_algs_are_read_back_by_who_verifies_each_by_its_kid()
-> Result<(), Box<dyn Error>> {
    let signers = [
        generated(SigningAlgorithm::Es256)?,
        generated(SigningAlgorithm::Ed25519)?,
        Jwk::<Private>::generate_rsa_expected(SigningAlgorithm::Rs256, RsaModulus::Bits2048)?,
    ];

    let verifiers: Vec<_> = signers.iter().map(AnyBoundPrivate::public).collect();

    let remote = JwkSet::publish(&verifiers)?;

    let set = JwkSet::read_public(remote.as_bytes())?;

    assert!(set.discarded().is_empty());

    each_signer_found_in(&set, &signers)
}

#[test]
fn a_rotation_keeps_the_previous_key_until_it_is_left_out() -> Result<(), Box<dyn Error>> {
    let [previous, current, next, newer] = [
        generated(SigningAlgorithm::Es256)?,
        generated(SigningAlgorithm::Es256)?,
        generated(SigningAlgorithm::Es256)?,
        generated(SigningAlgorithm::Es256)?,
    ];

    // The next key is published before it signs; the previous one while its tokens live.
    let remote = JwkSet::publish(&[previous.public(), current.public(), next.public()])?;

    let set = JwkSet::read_public(remote.as_bytes())?;

    each_signer_found_in(&set, [&previous, &current, &next])?;

    // Rotated: the previous one left out, the next one signs, a newer one published ahead.
    let remote = JwkSet::publish(&[current.public(), next.public(), newer.public()])?;

    let set = JwkSet::read_public(remote.as_bytes())?;

    assert_eq!(set.get(previous.kid()).err(), Some(GetErrors::UnknownKid));

    each_signer_found_in(&set, [&current, &next, &newer])
}

#[test]
fn a_key_who_verifies_cant_read_is_left_out_and_the_rest_still_read() -> Result<(), Box<dyn Error>>
{
    let signers = [
        generated(SigningAlgorithm::Es256)?,
        generated(SigningAlgorithm::Ed25519)?,
    ];

    let verifiers: Vec<_> = signers.iter().map(AnyBoundPrivate::public).collect();

    let mut remote: Value = serde_json::from_str(&JwkSet::publish(&verifiers)?)?;

    // RFC 8037 A.6: an X25519 key, for key agreement, of another server's set.
    remote
        .get_mut("keys")
        .and_then(Value::as_array_mut)
        .ok_or("keys is not an array")?
        .push(json!({
            "kty": "OKP", "crv": "X25519", "kid": "agreement",
            "x": "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo",
        }));

    let set = JwkSet::read_public(remote.to_string().as_bytes())?;

    assert_eq!(
        set.discarded()
            .iter()
            .map(|key| key.index())
            .collect::<Vec<_>>(),
        [2]
    );

    each_signer_found_in(&set, &signers)
}

#[test]
fn a_set_with_a_private_key_published_by_mistake_is_not_read() -> Result<(), Box<dyn Error>> {
    let signer = generated(SigningAlgorithm::Es256)?;

    let current = signer.public().to_public_json();

    let leaked = signer.into_private_json()?;

    let remote = format!(r#"{{"keys":[{current},{}]}}"#, leaked.as_str());

    assert_eq!(
        JwkSet::read_public(remote.as_bytes()).err(),
        Some(JwkSetErrors::SecretMember {
            index: 1,
            name: "d"
        })
    );

    Ok(())
}
