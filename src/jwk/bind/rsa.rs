use crate::key::Public;

use crate::key::Private;

use crate::jwk::key_types::AnyPublicKey;

use crate::jwk::key_types::AnyPrivateKey;

use crate::key::material::RsaPublicKey;

use crate::key::material::RsaPrivateKey;

use super::bound::Bound;

use super::errors::BindErrors;

/// The same key for every RSA algorithm: the algorithm only picks the hash and the padding, so a
/// key bound to one holds what it holds bound to any other.
macro_rules! rsa_bound {
    ($($alg:ident),+ $(,)?) => {$(
        impl Bound for Public<crate::jwa::$alg> {
            type From = AnyPublicKey;

            fn take(material: AnyPublicKey) -> Result<RsaPublicKey, BindErrors> {
                match material {
                    AnyPublicKey::Rsa(key) => Ok(key),

                    _ => Err(BindErrors::MaterialAndCandidates),
                }
            }
        }

        impl Bound for Private<crate::jwa::$alg> {
            type From = AnyPrivateKey;

            fn take(material: AnyPrivateKey) -> Result<RsaPrivateKey, BindErrors> {
                match material {
                    AnyPrivateKey::Rsa(key) => Ok(key),

                    _ => Err(BindErrors::MaterialAndCandidates),
                }
            }
        }
    )+};
}

rsa_bound!(Rs256, Rs384, Rs512);

rsa_bound!(Ps256, Ps384, Ps512);
