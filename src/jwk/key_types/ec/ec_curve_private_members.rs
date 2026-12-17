use crate::base64url;

use crate::key::material::NamedCurve;

use super::super::private_members::Exports;

use crate::key::material::EcCurvePrivateKey;

use super::super::public_members::Publishes;

use super::super::private_members::PrivateMembers;

/// The members of its public key and `d`, the full size of the field, leading zeros kept
/// (RFC 7518 §6.2.2.1).
impl<C> Exports for EcCurvePrivateKey<C>
where
    C: NamedCurve,
{
    fn private_members(&self) -> Option<PrivateMembers> {
        let d = base64url::encode_secret(&self.d())?;

        Some(PrivateMembers::of(self.public_members()).with("d", d))
    }
}
