use crate::base64url;

use crate::jwa::KeyType;

use crate::key::material::OctSecretKey;

use super::super::private_members::Exports;

use super::super::private_members::PrivateMembers;

/// `k`, the bytes of the secret (RFC 7518 §6.4.1), after its `kty`: a secret has no public
/// members.
impl Exports for OctSecretKey {
    fn private_members(&self) -> Option<PrivateMembers> {
        let k = base64url::encode_secret(self.secret())?;

        Some(PrivateMembers::new(KeyType::Oct).with("k", k))
    }
}
