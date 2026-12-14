use crate::key::Key;

use crate::jwa::Hs256;

use crate::jwa::Hs384;

use crate::jwa::Hs512;

use crate::key::Secret;

use crate::jws::Verifier;

use aws_lc_rs::hmac::verify;

use crate::jws::VerifierErrors;

use crate::jws::verification::sealed::Sealed;

/// HMAC with SHA-256 (RFC 7518 §3.2): the 32 bytes made again, from the state the secret was
/// keyed into once, and compared in constant time, all of them. A tag cut short is refused by its
/// length, never compared by its first bytes.
impl Verifier for Key<Secret<Hs256>> {
    type Alg = Hs256;

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        verify(&self.held().keyed().hs256, signing_input, signature)
            .map_err(|_| VerifierErrors::InvalidSignature)
    }
}

/// HMAC with SHA-384 (RFC 7518 §3.2): 48 bytes. As [`Hs256`].
impl Verifier for Key<Secret<Hs384>> {
    type Alg = Hs384;

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        verify(&self.held().keyed().hs384, signing_input, signature)
            .map_err(|_| VerifierErrors::InvalidSignature)
    }
}

/// HMAC with SHA-512 (RFC 7518 §3.2): 64 bytes. As [`Hs256`].
impl Verifier for Key<Secret<Hs512>> {
    type Alg = Hs512;

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        verify(&self.held().keyed().hs512, signing_input, signature)
            .map_err(|_| VerifierErrors::InvalidSignature)
    }
}

impl Sealed for Key<Secret<Hs256>> {}

impl Sealed for Key<Secret<Hs384>> {}

impl Sealed for Key<Secret<Hs512>> {}
