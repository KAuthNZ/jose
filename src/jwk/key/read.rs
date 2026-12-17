use serde_json::Map;

use serde_json::Value;

use crate::key::Public;

use crate::key::Secret;

use crate::key::Private;

use crate::jwk::fit::Candidates;

use crate::jwk::raw::ScrubbedMembers;

use crate::jwk::key_types::AnyPublicKey;

use crate::jwk::key_types::AnySecretKey;

use crate::jwk::key_types::AnyPrivateKey;

use super::jwk::Jwk;

use super::errors::JwkErrors;

use super::common_members::CommonMembers;

use super::unbound_material::UnboundMaterial;

#[cfg(feature = "x509")]
use crate::jwk::CertificateChain;

#[cfg(feature = "x509")]
use crate::jwk::CertificateErrors;

impl Jwk<Public> {
    /// A JWK with its public members only: one with a secret member is refused, not trimmed.
    pub fn read_public(source: &[u8]) -> Result<Self, JwkErrors> {
        Self::from_common(CommonMembers::read(source)?)
    }

    /// From members already parsed, as each key of a JWK Set is.
    pub(in crate::jwk) fn from_members(members: ScrubbedMembers) -> Result<Self, JwkErrors> {
        Self::from_common(CommonMembers::from_members(members)?)
    }

    /// An object already parsed inside another JSON, with no name repeated in it: the `jwk` of a
    /// JOSE header (RFC 7515 §4.1.3).
    pub(crate) fn from_object(members: Map<String, Value>) -> Result<Self, JwkErrors> {
        Self::from_members(ScrubbedMembers::new(members))
    }

    fn from_common(common: CommonMembers) -> Result<Self, JwkErrors> {
        #[cfg(feature = "x509")]
        let (x5c, material) = common.material.take_x5c();

        #[cfg(not(feature = "x509"))]
        let material = common.material;

        let public_material = AnyPublicKey::classify(&common.kty, material)?;

        let candidates = Candidates::of_public(&public_material, &common.metadata)?;

        let held = UnboundMaterial {
            candidates,

            alg: common.metadata.alg(),
            material: public_material,
        };

        #[cfg(feature = "x509")]
        let certificates = x5c
            .as_ref()
            .map(|x5c| CertificateChain::read(x5c, &held))
            .transpose()?;

        Ok(Self {
            held,
            #[cfg(feature = "x509")]
            certificates,

            kid: common.kid,
            key_ops: common.metadata.key_ops().cloned(),
        })
    }
}

impl Jwk<Private> {
    /// A JWK with every secret member its family requires.
    pub fn read_private(source: &[u8]) -> Result<Self, JwkErrors> {
        let common = CommonMembers::read(source)?;

        let private_material = AnyPrivateKey::classify(&common.kty, common.material)?;

        let candidates = Candidates::of_private(&private_material, &common.metadata)?;

        Ok(Self {
            kid: common.kid,
            key_ops: common.metadata.key_ops().cloned(),
            held: UnboundMaterial {
                alg: common.metadata.alg(),

                material: private_material,
                candidates,
            },
            #[cfg(feature = "x509")]
            certificates: None,
        })
    }
}

impl Jwk<Secret> {
    /// A symmetric JWK: `oct`.
    pub fn read_secret(source: &[u8]) -> Result<Self, JwkErrors> {
        Self::from_common(CommonMembers::read(source)?)
    }

    /// From members already parsed, as each key of a set of secrets is.
    pub(in crate::jwk) fn from_members(members: ScrubbedMembers) -> Result<Self, JwkErrors> {
        Self::from_common(CommonMembers::from_members(members)?)
    }

    fn from_common(common: CommonMembers) -> Result<Self, JwkErrors> {
        #[cfg(feature = "x509")]
        if common.material.has_x5c() {
            return Err(CertificateErrors::SecretKey.into());
        }

        let secret_material = AnySecretKey::classify(&common.kty, common.material)?;

        let candidates = Candidates::of_secret(&secret_material, &common.metadata)?;

        Ok(Self {
            held: UnboundMaterial {
                candidates,

                alg: common.metadata.alg(),
                material: secret_material,
            },

            kid: common.kid,

            key_ops: common.metadata.key_ops().cloned(),

            #[cfg(feature = "x509")]
            certificates: None,
        })
    }
}
