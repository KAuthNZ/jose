use super::holds::Holds;

use super::super::mode::Public;

use super::super::mode::Private;

use super::super::material::RsaPublicKey;

use super::super::material::RsaPrivateKey;

/// The same key for every RSA algorithm: the algorithm only picks the hash and the padding, so a
/// key bound to one holds what it holds bound to any other.
macro_rules! rsa_holds {
    ($($alg:ident),+ $(,)?) => {$(
        impl Holds for Public<crate::jwa::$alg> {
            type Held = RsaPublicKey;
        }

        impl Holds for Private<crate::jwa::$alg> {
            type Held = RsaPrivateKey;
        }
    )+};
}

rsa_holds!(Rs256, Rs384, Rs512);

rsa_holds!(Ps256, Ps384, Ps512);
