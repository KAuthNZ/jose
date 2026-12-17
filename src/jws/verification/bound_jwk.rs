use crate::key::Key;

use crate::jwk::Jwk;

use crate::key::Holds;

use crate::key::Public;

use crate::key::Secret;

use super::sealed::Sealed;

use super::verifier::Verifier;

use crate::jwa::SigningAlgorithm;

use super::verifier_errors::VerifierErrors;

/// Its key verifies, under the alg it was bound to: a token that names another is refused before
/// its signature is checked (RFC 8725 §3.1).
impl<A> Verifier for Jwk<Public<A>>
where
    Public<A>: Holds,
    Key<Public<A>>: Verifier,
{
    fn alg(&self) -> SigningAlgorithm {
        self.key().alg()
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        self.key().verify(signing_input, signature)
    }
}

/// Its secret verifies, under the alg it was bound to: a token that names another is refused
/// before its signature is checked (RFC 8725 §3.1).
impl<A> Verifier for Jwk<Secret<A>>
where
    Secret<A>: Holds,
    Key<Secret<A>>: Verifier,
{
    fn alg(&self) -> SigningAlgorithm {
        self.key().alg()
    }

    fn verify(&self, signing_input: &[u8], signature: &[u8]) -> Result<(), VerifierErrors> {
        self.key().verify(signing_input, signature)
    }
}

impl<A> Sealed for Jwk<Public<A>>
where
    Public<A>: Holds,
    Key<Public<A>>: Verifier,
{
}

impl<A> Sealed for Jwk<Secret<A>>
where
    Secret<A>: Holds,
    Key<Secret<A>>: Verifier,
{
}
