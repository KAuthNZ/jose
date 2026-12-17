//! A key that travels with its token, as the one of a DPoP proof (RFC 9449 §4.3): the public side
//! of the key that signs, embedded by the crate as the `jwk` of the header with its `kid`, read
//! back by who verifies and bound to the alg the header names once that alg is one it accepts.

use std::error::Error;

use kauthnz_jose::jws::Jws;

use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::key::Private;

use kauthnz_jose::key::RsaModulus;

use kauthnz_jose::jwk::AnyBoundPrivate;

use kauthnz_jose::jwa::SigningAlgorithm;

/// The algorithms a server takes a proof under: the alg comes from the token, since the key does,
/// and only from this list.
fn accepted() -> Vec<SigningAlgorithm> {
    let classic = [
        SigningAlgorithm::Es256,
        SigningAlgorithm::Es384,
        SigningAlgorithm::Es512,
        SigningAlgorithm::Ed25519,
        SigningAlgorithm::Ps256,
    ];

    #[cfg(feature = "ml-dsa")]
    let post_quantum = [
        SigningAlgorithm::MlDsa44,
        SigningAlgorithm::MlDsa65,
        SigningAlgorithm::MlDsa87,
    ];

    #[cfg(not(feature = "ml-dsa"))]
    let post_quantum = [];

    classic.into_iter().chain(post_quantum).collect()
}

/// A client's key of `alg`, generated at run time: RSA at its smallest size.
fn client(alg: SigningAlgorithm) -> Result<AnyBoundPrivate, Box<dyn Error>> {
    Ok(match alg {
        SigningAlgorithm::Ps256 => {
            Jwk::<Private>::generate_rsa_expected(alg, RsaModulus::Bits2048)?
        }

        _ => Jwk::<Private>::generate_expected(alg)?,
    })
}

/// What who verifies `proof` finds: the `kid` of its header and the thumbprint of the key it
/// carries, once that key, bound to the alg the header names, verified it.
fn verified_with_its_own_key(proof: &str) -> Result<(Option<String>, String), Box<dyn Error>> {
    let headers = Jws::verifier(proof).compact()?.headers();

    let alg = headers.alg();

    if !accepted().contains(&alg) {
        return Err(format!("{alg:?} is not accepted").into());
    }

    let jwk = headers.jwk().cloned().ok_or("no jwk")?.bind_expected(alg)?;

    let found = (
        headers.kid().map(str::to_owned),
        jwk.thumbprint().to_string(),
    );

    headers.verify(&jwk)?;

    Ok(found)
}

/// The `jwk` a key bound at run time embeds is the public side of that very key, its `kid` beside
/// it: it verifies the proof, and its thumbprint, what a token is bound to as `cnf.jkt`, is the
/// one of the client's key. The AKP key of ML-DSA carries its alg, which its material doesn't say.
#[test]
fn a_key_bound_at_run_time_embeds_the_public_key_that_verifies_its_proof()
-> Result<(), Box<dyn Error>> {
    for alg in accepted() {
        let client = client(alg)?;

        let proof = Jws::signer()
            .compact()
            .payload(r#"{"htm":"POST","htu":"https://rs.example/orders"}"#)
            .sign_embedding_jwk(&client)?;

        let (kid, jkt) = verified_with_its_own_key(&proof)?;

        assert_eq!(kid.as_deref(), client.kid(), "{alg:?}");

        assert_eq!(jkt, client.thumbprint().to_string(), "{alg:?}");
    }

    Ok(())
}
