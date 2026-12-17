use crate::key::Public;

use crate::jwa::MlDsa44;

use crate::jwa::MlDsa65;

use crate::jwa::MlDsa87;

use crate::key::Private;

use ml_dsa::MlDsaParams;

use super::bound::Bound;

use super::errors::BindErrors;

use ml_dsa::EncodedVerifyingKey;

use crate::jwk::key_types::AkpErrors;

use crate::jwk::key_types::AnyPublicKey;

use crate::jwk::key_types::AnyPrivateKey;

use crate::key::material::MlDsaPublicKey;

use crate::key::material::MlDsaPrivateKey;

/// `pub` read for the set `P`, of its length already: fit took only the algorithms whose public
/// keys have the length of `pub`.
fn public<P>(material: AnyPublicKey) -> Result<MlDsaPublicKey<P>, BindErrors>
where
    P: MlDsaParams,
{
    let AnyPublicKey::Akp(key) = material else {
        return Err(BindErrors::MaterialAndCandidates);
    };

    let encoded = <&EncodedVerifyingKey<P>>::try_from(key.as_bytes())
        .map_err(|_| BindErrors::MaterialAndCandidates)?;

    Ok(MlDsaPublicKey::from_bytes(encoded))
}

/// `pub` and `priv` read for the set `P`, which is what says `priv` has to be the 32 bytes of a
/// seed (RFC 9964 §4, §7.3) and the seed of `pub` (§7.4).
fn private<P>(material: AnyPrivateKey) -> Result<MlDsaPrivateKey<P>, BindErrors>
where
    P: MlDsaParams,
{
    let AnyPrivateKey::Akp(key) = material else {
        return Err(BindErrors::MaterialAndCandidates);
    };

    let (public, private) = key.as_bytes();

    let encoded = <&EncodedVerifyingKey<P>>::try_from(public)
        .map_err(|_| BindErrors::MaterialAndCandidates)?;

    let seed = <&[u8; 32]>::try_from(private)
        .map_err(|_| BindErrors::Akp(AkpErrors::InvalidLength("priv")))?;

    MlDsaPrivateKey::from_bytes(encoded, seed).map_err(BindErrors::MlDsa)
}

impl Bound for Public<MlDsa44> {
    type From = AnyPublicKey;

    fn take(material: AnyPublicKey) -> Result<MlDsaPublicKey<ml_dsa::MlDsa44>, BindErrors> {
        public(material)
    }
}

impl Bound for Private<MlDsa44> {
    type From = AnyPrivateKey;

    fn take(material: AnyPrivateKey) -> Result<MlDsaPrivateKey<ml_dsa::MlDsa44>, BindErrors> {
        private(material)
    }
}

impl Bound for Public<MlDsa65> {
    type From = AnyPublicKey;

    fn take(material: AnyPublicKey) -> Result<MlDsaPublicKey<ml_dsa::MlDsa65>, BindErrors> {
        public(material)
    }
}

impl Bound for Private<MlDsa65> {
    type From = AnyPrivateKey;

    fn take(material: AnyPrivateKey) -> Result<MlDsaPrivateKey<ml_dsa::MlDsa65>, BindErrors> {
        private(material)
    }
}

impl Bound for Public<MlDsa87> {
    type From = AnyPublicKey;

    fn take(material: AnyPublicKey) -> Result<MlDsaPublicKey<ml_dsa::MlDsa87>, BindErrors> {
        public(material)
    }
}

impl Bound for Private<MlDsa87> {
    type From = AnyPrivateKey;

    fn take(material: AnyPrivateKey) -> Result<MlDsaPrivateKey<ml_dsa::MlDsa87>, BindErrors> {
        private(material)
    }
}
