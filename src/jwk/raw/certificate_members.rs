/// The `x5c` of a JWK as it came (RFC 7517 §4.7), and the `x5t#S256` that came beside it
/// (§4.9): the thumbprint of a certificate, kept only where there is one to be the hash of.
pub(in crate::jwk) struct CertificateMembers {
    pub(in crate::jwk) x5c: Vec<String>,

    pub(in crate::jwk) x5t_s256: Option<String>,
}
