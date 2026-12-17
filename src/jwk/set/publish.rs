use crate::key::Public;

use crate::jwk::AnyBoundPublic;

use super::jwk_set::JwkSet;

use super::constants::MAX_KEYS;

use super::publish_errors::PublishErrors;

impl JwkSet<Public> {
    /// The JWK Set to publish, as at a `jwks_uri`: each key as its
    /// [`to_public_json`](AnyBoundPublic::to_public_json), in the order given. By the rules
    /// [`read_public`](Self::read_public) reads with, so what is published here is read back
    /// whole: one key or more, at most 32, and with more than one, each with its own `kid`. Of
    /// public keys only: a secret can't be given (OpenID Connect Discovery §3).
    ///
    /// ```
    /// use kauthnz_jose::jwk::Jwk;
    ///
    /// use kauthnz_jose::jwk::JwkSet;
    ///
    /// use kauthnz_jose::key::Private;
    ///
    /// use kauthnz_jose::jwa::SigningAlgorithm;
    ///
    /// let current = Jwk::<Private>::generate_expected(SigningAlgorithm::Es256)?;
    ///
    /// let next = Jwk::<Private>::generate_expected(SigningAlgorithm::Ed25519)?;
    ///
    /// let jwks = JwkSet::publish(&[current.public(), next.public()])?;
    ///
    /// let read = JwkSet::read_public(jwks.as_bytes())?;
    ///
    /// assert!(read.discarded().is_empty());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn publish(keys: &[AnyBoundPublic]) -> Result<String, PublishErrors> {
        if keys.is_empty() {
            return Err(PublishErrors::Empty);
        }

        if keys.len() > MAX_KEYS {
            return Err(PublishErrors::TooManyKeys);
        }

        if keys.len() > 1 {
            for (index, key) in keys.iter().enumerate() {
                let Some(kid) = key.kid() else {
                    return Err(PublishErrors::MissingKid { index });
                };

                if keys
                    .iter()
                    .take(index)
                    .any(|earlier| earlier.kid() == Some(kid))
                {
                    return Err(PublishErrors::DuplicateKid { index });
                }
            }
        }

        // Each entry is already a JSON object, written by the key itself.
        let entries: Vec<String> = keys.iter().map(AnyBoundPublic::to_public_json).collect();

        Ok(format!(r#"{{"keys":[{}]}}"#, entries.join(",")))
    }
}
