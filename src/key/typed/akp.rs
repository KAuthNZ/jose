use crate::jwa::MlDsa44;

use crate::jwa::MlDsa65;

use crate::jwa::MlDsa87;

use super::holds::Holds;

use super::super::mode::Public;

use super::super::mode::Private;

use super::super::material::MlDsaPublicKey;

use super::super::material::MlDsaPrivateKey;

/// Each algorithm with the parameter set of the backend of its same name (RFC 9964 §5).
impl Holds for Public<MlDsa44> {
    type Held = MlDsaPublicKey<ml_dsa::MlDsa44>;
}

impl Holds for Private<MlDsa44> {
    type Held = MlDsaPrivateKey<ml_dsa::MlDsa44>;
}

impl Holds for Public<MlDsa65> {
    type Held = MlDsaPublicKey<ml_dsa::MlDsa65>;
}

impl Holds for Private<MlDsa65> {
    type Held = MlDsaPrivateKey<ml_dsa::MlDsa65>;
}

impl Holds for Public<MlDsa87> {
    type Held = MlDsaPublicKey<ml_dsa::MlDsa87>;
}

impl Holds for Private<MlDsa87> {
    type Held = MlDsaPrivateKey<ml_dsa::MlDsa87>;
}
