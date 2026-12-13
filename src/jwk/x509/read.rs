use base64ct::Base64;

use base64ct::Encoding;

use x509_cert::Certificate;

use x509_cert::der::Decode;

use crate::jwk::Publishes;

use super::errors::CertificateErrors;

use super::certificate_chain::CertificateChain;

impl CertificateChain {
    /// The `x5c` of a JWK as it came, each certificate the base64 of its DER, not base64url
    /// (RFC 7517 §4.7): every one read as strict DER, then the key of the first one compared with
    /// the key of the JWK.
    pub(in crate::jwk) fn read<K>(x5c: &[String], key: &K) -> Result<Self, CertificateErrors>
    where
        K: Publishes,
    {
        let mut read = x5c
            .iter()
            .enumerate()
            .map(|(index, text)| Self::read_one(index, text));

        let (first, certificate) = read.next().ok_or(CertificateErrors::Empty)??;

        let rest = read
            .map(|certificate| certificate.map(|(der, _)| der))
            .collect::<Result<Vec<_>, _>>()?;

        let carried = Self::key_members(certificate.tbs_certificate().subject_public_key_info())?;

        if carried != key.public_members() {
            return Err(CertificateErrors::KeyMismatch);
        }

        Ok(Self { first, rest })
    }

    fn read_one(index: usize, text: &str) -> Result<(Vec<u8>, Certificate), CertificateErrors> {
        let der = Base64::decode_vec(text).map_err(|_| CertificateErrors::NotBase64 { index })?;

        let certificate = Certificate::from_der(&der)
            .map_err(|_| CertificateErrors::NotACertificate { index })?;

        Ok((der, certificate))
    }
}
