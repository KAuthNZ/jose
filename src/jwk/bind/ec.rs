use p256::NistP256;

use p384::NistP384;

use p521::NistP521;

use crate::jwa::Es256;

use crate::jwa::Es384;

use crate::jwa::Es512;

use crate::key::Public;

use crate::key::Private;

use crate::jwk::key_types::EcPublicKey;

use crate::jwk::key_types::AnyPublicKey;

use crate::jwk::key_types::EcPrivateKey;

use crate::jwk::key_types::AnyPrivateKey;

use crate::key::material::EcCurvePublicKey;

use crate::key::material::EcCurvePrivateKey;

use super::bound::Bound;

use super::errors::BindErrors;

impl Bound for Public<Es256> {
    type From = AnyPublicKey;

    fn take(material: AnyPublicKey) -> Result<EcCurvePublicKey<NistP256>, BindErrors> {
        match material {
            AnyPublicKey::Ec(EcPublicKey::P256(key)) => Ok(key),

            _ => Err(BindErrors::MaterialAndCandidates),
        }
    }
}

impl Bound for Private<Es256> {
    type From = AnyPrivateKey;

    fn take(material: AnyPrivateKey) -> Result<EcCurvePrivateKey<NistP256>, BindErrors> {
        match material {
            AnyPrivateKey::Ec(EcPrivateKey::P256(key)) => Ok(key),

            _ => Err(BindErrors::MaterialAndCandidates),
        }
    }
}

impl Bound for Public<Es384> {
    type From = AnyPublicKey;

    fn take(material: AnyPublicKey) -> Result<EcCurvePublicKey<NistP384>, BindErrors> {
        match material {
            AnyPublicKey::Ec(EcPublicKey::P384(key)) => Ok(key),

            _ => Err(BindErrors::MaterialAndCandidates),
        }
    }
}

impl Bound for Private<Es384> {
    type From = AnyPrivateKey;

    fn take(material: AnyPrivateKey) -> Result<EcCurvePrivateKey<NistP384>, BindErrors> {
        match material {
            AnyPrivateKey::Ec(EcPrivateKey::P384(key)) => Ok(key),

            _ => Err(BindErrors::MaterialAndCandidates),
        }
    }
}

impl Bound for Public<Es512> {
    type From = AnyPublicKey;

    fn take(material: AnyPublicKey) -> Result<EcCurvePublicKey<NistP521>, BindErrors> {
        match material {
            AnyPublicKey::Ec(EcPublicKey::P521(key)) => Ok(key),

            _ => Err(BindErrors::MaterialAndCandidates),
        }
    }
}

impl Bound for Private<Es512> {
    type From = AnyPrivateKey;

    fn take(material: AnyPrivateKey) -> Result<EcCurvePrivateKey<NistP521>, BindErrors> {
        match material {
            AnyPrivateKey::Ec(EcPrivateKey::P521(key)) => Ok(key),

            _ => Err(BindErrors::MaterialAndCandidates),
        }
    }
}
