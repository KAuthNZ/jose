use hmac::Hmac;

use sha2::Sha256;

use sha2::Sha384;

use sha2::Sha512;

use hmac::Mac as _;

use crate::key::Key;

use crate::jwa::Hs256;

use crate::jwa::Hs384;

use crate::jwa::Hs512;

use hmac::KeyInit as _;

use crate::key::Secret;

use crate::jws::Signer;

use crate::jws::SignerErrors;

use crate::jwa::SigningAlgorithm;

use crate::jwa::TypedSigningAlgorithm;

/// HMAC with SHA-256 (RFC 7518 §3.2): 32 bytes. The secret already has at least that many: the
/// key checked it when it was made.
impl Signer for Key<Secret<Hs256>> {
    fn alg(&self) -> SigningAlgorithm {
        Hs256::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.held().secret())
            .map_err(|_| SignerErrors::Backend)?;

        mac.update(signing_input);

        Ok(mac.finalize().into_bytes().to_vec())
    }
}

/// HMAC with SHA-384 (RFC 7518 §3.2): 48 bytes, as [`Hs256`].
impl Signer for Key<Secret<Hs384>> {
    fn alg(&self) -> SigningAlgorithm {
        Hs384::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        let mut mac = Hmac::<Sha384>::new_from_slice(self.held().secret())
            .map_err(|_| SignerErrors::Backend)?;

        mac.update(signing_input);

        Ok(mac.finalize().into_bytes().to_vec())
    }
}

/// HMAC with SHA-512 (RFC 7518 §3.2): 64 bytes, as [`Hs256`].
impl Signer for Key<Secret<Hs512>> {
    fn alg(&self) -> SigningAlgorithm {
        Hs512::ALG
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        let mut mac = Hmac::<Sha512>::new_from_slice(self.held().secret())
            .map_err(|_| SignerErrors::Backend)?;

        mac.update(signing_input);

        Ok(mac.finalize().into_bytes().to_vec())
    }
}
