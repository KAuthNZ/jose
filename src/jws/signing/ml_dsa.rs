use crate::key::Key;

use ml_dsa::MlDsaParams;

use crate::jwa::MlDsa44;

use crate::jwa::MlDsa65;

use crate::jwa::MlDsa87;

use crate::key::Private;

use super::signer::Signer;

use crate::jwa::SigningAlgorithm;

use super::watched_rng::WatchedRng;

use crate::jwa::TypedSigningAlgorithm;

use super::signer_errors::SignerErrors;

use crate::key::material::MlDsaPrivateKey;

/// ML-DSA as RFC 9964 §5 signs: pure (FIPS 204 Algorithm 2), with an empty context. Hedged: each
/// signature mixes in 256 fresh random bits, so the same input gives a new one each time, which
/// RFC 9881 §9 finds easier to harden against fault and side-channel attacks than the
/// deterministic variant.
fn hedged<P>(key: &MlDsaPrivateKey<P>, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors>
where
    P: MlDsaParams,
{
    let mut rng = WatchedRng::default();

    let signature = key
        .expanded_key()
        .sign_randomized(signing_input, &[], &mut rng)
        .map_err(|_| {
            if rng.failed() {
                SignerErrors::Rng
            } else {
                SignerErrors::Backend
            }
        })?;

    Ok(signature.encode().to_vec())
}

impl Signer for Key<Private<MlDsa44>> {
    fn alg(&self) -> SigningAlgorithm {
        MlDsa44::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        hedged(self.held(), signing_input)
    }
}

impl Signer for Key<Private<MlDsa65>> {
    fn alg(&self) -> SigningAlgorithm {
        MlDsa65::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        hedged(self.held(), signing_input)
    }
}

impl Signer for Key<Private<MlDsa87>> {
    fn alg(&self) -> SigningAlgorithm {
        MlDsa87::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        hedged(self.held(), signing_input)
    }
}
