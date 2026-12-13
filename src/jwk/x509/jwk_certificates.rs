use crate::key::Public;

use crate::jwk::Jwk;

use crate::jwk::key::JwkHolds;

use super::certificate_chain::CertificateChain;

impl<A> Jwk<Public<A>>
where
    Public<A>: JwkHolds,
{
    /// Its `x5c` (RFC 7517 §4.7), if it came with one: the first certificate proven to carry this
    /// key when the JWK was read, none validated against any authority. A private or a secret JWK
    /// never has one.
    pub fn certificates(&self) -> Option<&CertificateChain> {
        self.certificates.as_ref()
    }
}
