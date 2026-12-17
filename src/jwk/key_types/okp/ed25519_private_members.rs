use crate::base64url;

use super::super::private_members::Exports;

use crate::key::material::Ed25519PrivateKey;

use super::super::public_members::Publishes;

use super::super::private_members::PrivateMembers;

/// The members of its public key and `d`, the 32 bytes of the private key (RFC 8037 §2).
impl Exports for Ed25519PrivateKey {
    fn private_members(&self) -> Option<PrivateMembers> {
        let d = base64url::encode_secret(self.d())?;

        Some(PrivateMembers::of(self.public_members()).with("d", d))
    }
}
