use crate::key::Key;

use crate::jwa::Hs256;

use crate::jwa::Hs384;

use crate::jwa::Hs512;

use crate::key::Secret;

use crate::jws::Signer;

use crate::jws::SignerErrors;

use aws_lc_rs::hmac::Key as HmacKey;

use aws_lc_rs::hmac::sign_to_buffer;

use aws_lc_rs::digest::MAX_OUTPUT_LEN;

/// The tag, as long as the hash of `key`, from the state the secret was keyed into once.
fn sign_with(key: &HmacKey, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
    let mut tag = [0u8; MAX_OUTPUT_LEN];

    sign_to_buffer(key, signing_input, &mut tag)
        .map(|tag| tag.to_vec())
        .map_err(|_| SignerErrors::Backend)
}

/// HMAC with SHA-256 (RFC 7518 §3.2): 32 bytes. The secret already has at least that many: the
/// key checked it when it was made.
impl Signer for Key<Secret<Hs256>> {
    type Alg = Hs256;

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        sign_with(&self.held().keyed().hs256, signing_input)
    }
}

/// HMAC with SHA-384 (RFC 7518 §3.2): 48 bytes, as [`Hs256`].
impl Signer for Key<Secret<Hs384>> {
    type Alg = Hs384;

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        sign_with(&self.held().keyed().hs384, signing_input)
    }
}

/// HMAC with SHA-512 (RFC 7518 §3.2): 64 bytes, as [`Hs256`].
impl Signer for Key<Secret<Hs512>> {
    type Alg = Hs512;

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        sign_with(&self.held().keyed().hs512, signing_input)
    }
}
