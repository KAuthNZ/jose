use crate::jwa::Hs256;

use crate::jwa::Hs384;

use crate::jwa::Hs512;

use crate::key::Secret;

use crate::key::material::OctSecretKey;

use crate::jwk::key_types::AnySecretKey;

use super::bound::Bound;

use super::errors::BindErrors;

impl Bound for Secret<Hs256> {
    type From = AnySecretKey;

    fn take(material: AnySecretKey) -> Result<OctSecretKey, BindErrors> {
        let AnySecretKey::Oct(key) = material;

        Ok(key)
    }
}

impl Bound for Secret<Hs384> {
    type From = AnySecretKey;

    fn take(material: AnySecretKey) -> Result<OctSecretKey, BindErrors> {
        let AnySecretKey::Oct(key) = material;

        Ok(key)
    }
}

impl Bound for Secret<Hs512> {
    type From = AnySecretKey;

    fn take(material: AnySecretKey) -> Result<OctSecretKey, BindErrors> {
        let AnySecretKey::Oct(key) = material;

        Ok(key)
    }
}
