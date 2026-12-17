/// The certificates of a public JWK, its `x5c` (RFC 7517 §4.7), each as the DER it is, in the
/// order they came. The first one carries the key of the JWK, proven when it was read; none is
/// validated against any authority: whether to trust them is yours to decide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateChain {
    pub(super) first: Vec<u8>,

    pub(super) rest: Vec<Vec<u8>>,
}

impl CertificateChain {
    /// The certificate of the key, first as RFC 7517 §4.7 requires: what the self-signed method
    /// of RFC 8705 §2.2 compares with the one a client presents in its TLS handshake.
    pub fn first(&self) -> &[u8] {
        &self.first
    }

    /// Every certificate, the first one first.
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        std::iter::once(self.first.as_slice()).chain(self.rest.iter().map(Vec::as_slice))
    }
}
