use crate::base64url;

use ml_dsa::MlDsaParams;

use crate::key::material::MlDsaPrivateKey;

use super::super::private_members::Exports;

use super::super::public_members::Publishes;

use super::super::private_members::PrivateMembers;

/// The members of its public key and `priv`, the seed (RFC 9964 §4).
impl<P> Exports for MlDsaPrivateKey<P>
where
    P: MlDsaParams,
{
    fn private_members(&self) -> Option<PrivateMembers> {
        let seed = base64url::encode_secret(self.seed())?;

        Some(PrivateMembers::of(self.public_members()).with("priv", seed))
    }
}
