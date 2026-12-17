use crate::key::Key;

use crate::jwk::Jwk;

use super::signer::Signer;

use crate::key::Holds;

use crate::key::Secret;

use crate::key::Private;

use crate::jwa::SigningAlgorithm;

use super::signer_errors::SignerErrors;

/// Its key signs, under the alg it was bound to, and its `kid` goes with it: the key
/// [`key`](Jwk::key) hands over has none.
impl<A> Signer for Jwk<Private<A>>
where
    Private<A>: Holds,
    Key<Private<A>>: Signer,
{
    fn alg(&self) -> SigningAlgorithm {
        self.key().alg()
    }

    fn kid(&self) -> Option<&str> {
        // The inherent one: a path names it before the one of this trait.
        Jwk::kid(self)
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        self.key().sign(signing_input)
    }
}

/// Its secret signs, under the alg it was bound to, and its `kid` goes with it: the key
/// [`key`](Jwk::key) hands over has none.
impl<A> Signer for Jwk<Secret<A>>
where
    Secret<A>: Holds,
    Key<Secret<A>>: Signer,
{
    fn alg(&self) -> SigningAlgorithm {
        self.key().alg()
    }

    fn kid(&self) -> Option<&str> {
        Jwk::kid(self)
    }

    fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>, SignerErrors> {
        self.key().sign(signing_input)
    }
}
