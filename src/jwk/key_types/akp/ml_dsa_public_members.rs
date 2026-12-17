use crate::base64url;

use crate::jwa::KeyType;

use ml_dsa::MlDsaParams;

use crate::key::material::PublicSide;

use crate::key::material::MlDsaPublicKey;

use crate::key::material::MlDsaPrivateKey;

use super::super::public_members::Publishes;

use super::super::public_members::PublicMembers;

/// `kty` and `pub`, the encoded public key (RFC 9964 §5). Not `alg`: the material doesn't know
/// it, the key bound to it does.
impl<P> Publishes for MlDsaPublicKey<P>
where
    P: MlDsaParams,
{
    fn public_members(&self) -> PublicMembers {
        PublicMembers::new(KeyType::Akp).with("pub", base64url::encode(&self.to_bytes()))
    }
}

/// The members of its public key.
impl<P> Publishes for MlDsaPrivateKey<P>
where
    P: MlDsaParams,
{
    fn public_members(&self) -> PublicMembers {
        self.public().public_members()
    }
}
