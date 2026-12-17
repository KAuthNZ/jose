use crate::jwa::Ed25519;

use crate::key::Public;

use crate::key::Private;

use crate::jwk::key_types::OkpPublicKey;

use crate::jwk::key_types::AnyPublicKey;

use crate::jwk::key_types::OkpPrivateKey;

use crate::jwk::key_types::AnyPrivateKey;

use crate::key::material::Ed25519PublicKey;

use crate::key::material::Ed25519PrivateKey;

use super::bound::Bound;

use super::errors::BindErrors;

impl Bound for Public<Ed25519> {
    type From = AnyPublicKey;

    fn take(material: AnyPublicKey) -> Result<Ed25519PublicKey, BindErrors> {
        match material {
            AnyPublicKey::Okp(OkpPublicKey::Ed25519(key)) => Ok(key),

            _ => Err(BindErrors::MaterialAndCandidates),
        }
    }
}

impl Bound for Private<Ed25519> {
    type From = AnyPrivateKey;

    fn take(material: AnyPrivateKey) -> Result<Ed25519PrivateKey, BindErrors> {
        match material {
            AnyPrivateKey::Okp(OkpPrivateKey::Ed25519(key)) => Ok(key),

            _ => Err(BindErrors::MaterialAndCandidates),
        }
    }
}
