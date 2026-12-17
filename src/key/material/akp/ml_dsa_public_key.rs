use ml_dsa::MlDsaParams;

use ml_dsa::VerifyingKey;

use ml_dsa::EncodedVerifyingKey;

/// An ML-DSA public key of the parameter set `P`: what a key bound to the algorithm of `P`
/// verifies with. `P` is fixed by the type, so a key of one set can't be held as another.
///
/// `pub` in a module that can't be named from outside the crate: a bound key holds it.
#[derive(Debug, Clone, PartialEq)]
pub struct MlDsaPublicKey<P>(VerifyingKey<P>)
where
    P: MlDsaParams;

impl<P> MlDsaPublicKey<P>
where
    P: MlDsaParams,
{
    /// `pub` as RFC 9964 §5 writes it, read by `pkDecode` (FIPS 204 Algorithm 23). Its type
    /// already says its length, and that is the only rule: every 10 bits of `t1` are in range.
    pub(crate) fn from_bytes(bytes: &EncodedVerifyingKey<P>) -> Self {
        Self(VerifyingKey::decode(bytes))
    }

    /// One the private key already holds, derived from its seed.
    pub(super) fn from_backend(key: VerifyingKey<P>) -> Self {
        Self(key)
    }

    /// `pub` written by `pkEncode` (FIPS 204 Algorithm 22): the same bytes it was read from.
    pub(crate) fn to_bytes(&self) -> EncodedVerifyingKey<P> {
        self.0.encode()
    }

    /// The key of the backend, for whoever verifies with it: this type only keeps it of its set.
    pub(crate) fn verifying_key(&self) -> &VerifyingKey<P> {
        &self.0
    }
}
