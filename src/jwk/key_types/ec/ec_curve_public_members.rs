use crate::base64url;

use crate::jwa::KeyType;

use crate::key::material::NamedCurve;

use crate::key::material::PublicSide;

use crate::key::material::EcCurvePublicKey;

use crate::key::material::EcCurvePrivateKey;

use super::super::public_members::Publishes;

use super::super::public_members::PublicMembers;

/// `crv`, and `x` and `y` the full size of the field, leading zeros kept (RFC 7518 §6.2.1.2-3).
impl<C> Publishes for EcCurvePublicKey<C>
where
    C: NamedCurve,
{
    fn public_members(&self) -> PublicMembers {
        PublicMembers::new(KeyType::Ec)
            .with("crv", C::CURVE.name().to_owned())
            .with("x", base64url::encode(&self.x()))
            .with("y", base64url::encode(&self.y()))
    }
}

/// The members of its public key.
impl<C> Publishes for EcCurvePrivateKey<C>
where
    C: NamedCurve,
{
    fn public_members(&self) -> PublicMembers {
        self.public().public_members()
    }
}
