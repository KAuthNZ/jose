use x509_cert::der::Reader;

use x509_cert::der::SliceReader;

use x509_cert::der::asn1::UintRef;

use x509_cert::spki::SubjectPublicKeyInfoOwned;

use x509_cert::der::oid::db::rfc5912::RSA_ENCRYPTION;

use crate::base64url;

use crate::jwa::KeyType;

use crate::jwk::PublicMembers;

use super::errors::CertificateErrors;

use super::certificate_chain::CertificateChain;

impl CertificateChain {
    /// The key a certificate carries, written as the members of a JWK are (RFC 7638 §3.2), to be
    /// compared with the ones of the JWK it came in: one key, one writing.
    pub(super) fn key_members(
        spki: &SubjectPublicKeyInfoOwned,
    ) -> Result<PublicMembers, CertificateErrors> {
        let key = spki
            .subject_public_key
            .as_bytes()
            .ok_or(CertificateErrors::MalformedKey)?;

        let algorithm = &spki.algorithm;

        if algorithm.oid == RSA_ENCRYPTION {
            // RFC 3279 §2.3.1: the parameters of rsaEncryption MUST be NULL.
            return match algorithm
                .parameters
                .as_ref()
                .is_some_and(|params| params.is_null())
            {
                true => Self::rsa(key),

                false => Err(CertificateErrors::MalformedKey),
            };
        }

        Err(CertificateErrors::UnsupportedKey)
    }

    /// `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }` (RFC 8017 A.1.1),
    /// nothing after either, each without the leading zeros a JWK never writes (RFC 7518 §6.3.1).
    fn rsa(key: &[u8]) -> Result<PublicMembers, CertificateErrors> {
        let read = || -> x509_cert::der::Result<(UintRef<'_>, UintRef<'_>)> {
            let mut reader = SliceReader::new(key)?;

            let n_and_e = reader.sequence(|body| {
                Ok::<_, x509_cert::der::Error>((body.decode()?, body.decode()?))
            })?;

            reader.finish()?;

            Ok(n_and_e)
        };

        let (n, e) = read().map_err(|_| CertificateErrors::MalformedKey)?;

        Ok(PublicMembers::new(KeyType::Rsa)
            .with("n", base64url::encode(n.as_bytes()))
            .with("e", base64url::encode(e.as_bytes())))
    }
}
