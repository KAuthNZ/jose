use base64ct::Base64;

use base64ct::Encoding;

use sha2::Digest;

use sha2::Sha256;

use x509_cert::Certificate;

use x509_cert::der::Decode;

use crate::base64url;

use crate::jwk::Publishes;

use crate::jwk::raw::CertificateMembers;

use super::errors::CertificateErrors;

use super::certificate_chain::CertificateChain;

impl CertificateChain {
    /// The `x5c` of a JWK as it came, each certificate the base64 of its DER, not base64url
    /// (RFC 7517 §4.7): every one read as strict DER, then the `x5t#S256` beside it, if one came,
    /// compared with the thumbprint of the first one, and the key of the first one with the key of
    /// the JWK.
    pub(in crate::jwk) fn read<K>(
        members: &CertificateMembers,
        key: &K,
    ) -> Result<Self, CertificateErrors>
    where
        K: Publishes,
    {
        let mut read = members
            .x5c
            .iter()
            .enumerate()
            .map(|(index, text)| Self::read_one(index, text));

        let (first, certificate) = read.next().ok_or(CertificateErrors::Empty)??;

        let rest = read
            .map(|certificate| certificate.map(|(der, _)| der))
            .collect::<Result<Vec<_>, _>>()?;

        if let Some(x5t_s256) = &members.x5t_s256 {
            Self::check_thumbprint(x5t_s256, &first)?;
        }

        let carried = Self::key_members(certificate.tbs_certificate().subject_public_key_info())?;

        if carried != key.public_members() {
            return Err(CertificateErrors::KeyMismatch);
        }

        Ok(Self { first, rest })
    }

    /// `x5t#S256`, the base64url of the SHA-256 of the DER of a certificate (RFC 7517 §4.9): beside
    /// an `x5c`, of its first one, the one that carries the key.
    fn check_thumbprint(x5t_s256: &str, first: &[u8]) -> Result<(), CertificateErrors> {
        let thumbprint =
            base64url::decode(x5t_s256).map_err(|_| CertificateErrors::ThumbprintNotBase64url)?;

        if thumbprint.as_slice() != Sha256::digest(first).as_slice() {
            return Err(CertificateErrors::ThumbprintMismatch);
        }

        Ok(())
    }

    fn read_one(index: usize, text: &str) -> Result<(Vec<u8>, Certificate), CertificateErrors> {
        let der = Base64::decode_vec(text).map_err(|_| CertificateErrors::NotBase64 { index })?;

        let certificate = Certificate::from_der(&der)
            .map_err(|_| CertificateErrors::NotACertificate { index })?;

        Ok((der, certificate))
    }
}
