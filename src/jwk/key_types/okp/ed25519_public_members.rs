use crate::base64url;

use crate::jwa::Curve;

use crate::jwa::KeyType;

use crate::key::material::PublicSide;

use crate::key::material::Ed25519PublicKey;

use crate::key::material::Ed25519PrivateKey;

use super::super::public_members::Publishes;

use super::super::public_members::PublicMembers;

/// `crv` and `x`, the 32 bytes of the encoded point (RFC 8037 §2).
impl Publishes for Ed25519PublicKey {
    fn public_members(&self) -> PublicMembers {
        PublicMembers::new(KeyType::Okp)
            .with("crv", Curve::Ed25519.name().to_owned())
            .with("x", base64url::encode(self.as_bytes()))
    }
}

/// The members of its public key.
impl Publishes for Ed25519PrivateKey {
    fn public_members(&self) -> PublicMembers {
        self.public().public_members()
    }
}
