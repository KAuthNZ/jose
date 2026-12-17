use crate::base64url;

use crate::jwa::KeyType;

use crate::key::material::PublicSide;

use crate::key::material::RsaPublicKey;

use crate::key::material::RsaPrivateKey;

use super::super::public_members::Publishes;

use super::super::public_members::PublicMembers;

/// `n` and `e` as the Base64urlUInt they were read as (RFC 7518 §6.3.1), leading zeros
/// trimmed.
impl Publishes for RsaPublicKey {
    fn public_members(&self) -> PublicMembers {
        PublicMembers::new(KeyType::Rsa)
            .with("n", base64url::encode(&self.n()))
            .with("e", base64url::encode(&self.e()))
    }
}

/// The members of its public key.
impl Publishes for RsaPrivateKey {
    fn public_members(&self) -> PublicMembers {
        self.public().public_members()
    }
}
