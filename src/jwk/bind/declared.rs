use crate::jwa::Algorithm;

use crate::jwa::SigningAlgorithm;

use crate::jwk::key::UnboundMaterial;

use super::errors::BindErrors;

/// The signing algorithm a key declared for itself (RFC 7517 §4.4): the one it is bound to by
/// `bind_declared`. Not one its candidates suggest: a key that declares none is refused, even if
/// only one algorithm would take it.
pub(super) fn declared<K>(held: &UnboundMaterial<K>) -> Result<SigningAlgorithm, BindErrors> {
    match held.alg.map(|alg| alg.algorithm()) {
        None => Err(BindErrors::NoAlg),

        Some(Algorithm::Signing(alg)) => Ok(alg),

        // No JWE yet: a key declared for key management has nothing here to be bound to.
        Some(Algorithm::KeyManagement(_)) => Err(BindErrors::Unsupported),
    }
}
