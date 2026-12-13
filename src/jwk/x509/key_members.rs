use p256::NistP256;

use p384::NistP384;

use p521::NistP521;

use x509_cert::der::Any;

use x509_cert::der::Reader;

use elliptic_curve::FieldBytes;

use x509_cert::der::SliceReader;

use x509_cert::der::asn1::UintRef;

#[cfg(feature = "ml-dsa")]
use x509_cert::der::oid::db::fips204;

use x509_cert::der::oid::ObjectIdentifier;

use x509_cert::spki::SubjectPublicKeyInfoOwned;

use x509_cert::der::oid::db::rfc8410::ID_ED_25519;

use x509_cert::der::oid::db::rfc5912::SECP_256_R_1;

use x509_cert::der::oid::db::rfc5912::SECP_384_R_1;

use x509_cert::der::oid::db::rfc5912::SECP_521_R_1;

use x509_cert::der::oid::db::rfc5912::RSA_ENCRYPTION;

use x509_cert::der::oid::db::rfc5912::ID_EC_PUBLIC_KEY;

use crate::base64url;

use crate::jwa::Curve;

use crate::jwa::KeyType;

use crate::jwk::PublicMembers;

use crate::jwa::SigningAlgorithm;

use crate::key::material::NamedCurve;

use super::errors::CertificateErrors;

use super::certificate_chain::CertificateChain;

impl CertificateChain {
    /// The key a certificate carries, written as the members of a JWK are (RFC 7638 §3.2), to be
    /// compared with the ones of the JWK it came in: one key, one writing. Each algorithm checks
    /// its own parameters. Bytes equal to the ones of a key already read are as valid as it, so
    /// nothing here checks a point is on its curve.
    pub(super) fn key_members(
        spki: &SubjectPublicKeyInfoOwned,
    ) -> Result<PublicMembers, CertificateErrors> {
        let key = spki
            .subject_public_key
            .as_bytes()
            .ok_or(CertificateErrors::MalformedKey)?;

        let parameters = spki.algorithm.parameters.as_ref();

        match spki.algorithm.oid {
            RSA_ENCRYPTION => Self::rsa(parameters, key),

            ID_EC_PUBLIC_KEY => Self::ec(parameters, key),

            ID_ED_25519 => Self::ed25519(parameters, key),

            #[cfg(feature = "ml-dsa")]
            fips204::ID_ML_DSA_44 => Self::ml_dsa(SigningAlgorithm::MlDsa44, parameters, key),

            #[cfg(feature = "ml-dsa")]
            fips204::ID_ML_DSA_65 => Self::ml_dsa(SigningAlgorithm::MlDsa65, parameters, key),

            #[cfg(feature = "ml-dsa")]
            fips204::ID_ML_DSA_87 => Self::ml_dsa(SigningAlgorithm::MlDsa87, parameters, key),

            _ => Err(CertificateErrors::UnsupportedKey),
        }
    }

    /// `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }` (RFC 8017 A.1.1),
    /// nothing after either, each without the leading zeros a JWK never writes (RFC 7518 §6.3.1).
    fn rsa(parameters: Option<&Any>, key: &[u8]) -> Result<PublicMembers, CertificateErrors> {
        // RFC 3279 §2.3.1: the parameters of rsaEncryption MUST be NULL.
        if !parameters.is_some_and(Any::is_null) {
            return Err(CertificateErrors::MalformedKey);
        }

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

    /// `id-ecPublicKey` names its curve, the only parameters PKIX allows it (RFC 5480 §2.1.1). A
    /// curve no EC JWK here is read on is not compared.
    fn ec(parameters: Option<&Any>, key: &[u8]) -> Result<PublicMembers, CertificateErrors> {
        let curve = parameters
            .and_then(|parameters| parameters.decode_as::<ObjectIdentifier>().ok())
            .ok_or(CertificateErrors::MalformedKey)?;

        match curve {
            SECP_256_R_1 => Self::point::<NistP256>(key),

            SECP_384_R_1 => Self::point::<NistP384>(key),

            SECP_521_R_1 => Self::point::<NistP521>(key),

            _ => Err(CertificateErrors::UnsupportedKey),
        }
    }

    /// `ECPoint` (RFC 5480 §2.2): `04`, then `x` and `y`, each the size of the field of `C` as a
    /// JWK writes them (RFC 7518 §6.2.1.2-3). Compressed, `02` or `03`, it is a key nothing here
    /// decompresses; any other first octet MUST be rejected.
    fn point<C>(key: &[u8]) -> Result<PublicMembers, CertificateErrors>
    where
        C: NamedCurve,
    {
        let coordinates = match key.split_first() {
            Some((0x04, coordinates)) => coordinates,

            Some((0x02 | 0x03, _)) => return Err(CertificateErrors::UnsupportedKey),

            _ => return Err(CertificateErrors::MalformedKey),
        };

        let (x, y) = coordinates
            .split_at_checked(coordinates.len() / 2)
            .ok_or(CertificateErrors::MalformedKey)?;

        let x = FieldBytes::<C>::try_from(x).map_err(|_| CertificateErrors::MalformedKey)?;

        let y = FieldBytes::<C>::try_from(y).map_err(|_| CertificateErrors::MalformedKey)?;

        Ok(PublicMembers::new(KeyType::Ec)
            .with("crv", C::CURVE.name().to_owned())
            .with("x", base64url::encode(&x))
            .with("y", base64url::encode(&y)))
    }

    /// `x` of an OKP JWK (RFC 8037 §2).
    fn ed25519(parameters: Option<&Any>, key: &[u8]) -> Result<PublicMembers, CertificateErrors> {
        let x = Self::bare(SigningAlgorithm::Ed25519, parameters, key)?;

        Ok(PublicMembers::new(KeyType::Okp)
            .with("crv", Curve::Ed25519.name().to_owned())
            .with("x", base64url::encode(x)))
    }

    /// `pub` of an AKP JWK, and the `alg` its OID says, which its thumbprint hashes (RFC 9964 §6).
    #[cfg(feature = "ml-dsa")]
    fn ml_dsa(
        alg: SigningAlgorithm,
        parameters: Option<&Any>,
        key: &[u8],
    ) -> Result<PublicMembers, CertificateErrors> {
        let public = Self::bare(alg, parameters, key)?;

        Ok(PublicMembers::new(KeyType::Akp)
            .with("pub", base64url::encode(public))
            .with("alg", alg.name().to_owned()))
    }

    /// A key with no parameters, its bytes as they are and of the length `alg` gives its public
    /// keys: Ed25519 (RFC 8410 §3-4) and ML-DSA (RFC 9881 §2, §4).
    fn bare<'k>(
        alg: SigningAlgorithm,
        parameters: Option<&Any>,
        key: &'k [u8],
    ) -> Result<&'k [u8], CertificateErrors> {
        if parameters.is_some() || Some(key.len()) != alg.public_key_len() {
            return Err(CertificateErrors::MalformedKey);
        }

        Ok(key)
    }
}
