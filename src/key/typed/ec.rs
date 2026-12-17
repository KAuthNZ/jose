use p256::NistP256;

use p384::NistP384;

use p521::NistP521;

use crate::jwa::Es256;

use crate::jwa::Es384;

use crate::jwa::Es512;

use super::holds::Holds;

use super::super::mode::Public;

use super::super::mode::Private;

use super::super::material::EcCurvePublicKey;

use super::super::material::EcCurvePrivateKey;

/// Each algorithm with its one curve (RFC 7518 §3.4).
impl Holds for Public<Es256> {
    type Held = EcCurvePublicKey<NistP256>;
}

impl Holds for Private<Es256> {
    type Held = EcCurvePrivateKey<NistP256>;
}

impl Holds for Public<Es384> {
    type Held = EcCurvePublicKey<NistP384>;
}

impl Holds for Private<Es384> {
    type Held = EcCurvePrivateKey<NistP384>;
}

impl Holds for Public<Es512> {
    type Held = EcCurvePublicKey<NistP521>;
}

impl Holds for Private<Es512> {
    type Held = EcCurvePrivateKey<NistP521>;
}
