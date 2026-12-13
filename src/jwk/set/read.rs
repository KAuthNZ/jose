use crate::jwk::key::Jwk;

use crate::jwk::JwkErrors;

use crate::jwk::key::JwkHolds;

use crate::jwk::raw::ScrubbedMembers;

use crate::key::Public;

use crate::key::Secret;

use super::kids::kids;

use super::jwk_set::JwkSet;

use super::entries::entries;

use super::errors::JwkSetErrors;

use super::discarded_key::DiscardedKey;

use super::secret_members::no_secret_members;

use super::asymmetric_keys::no_asymmetric_keys;

impl JwkSet<Public> {
    /// A published JWK Set, as from a `jwks_uri`: its shape, then no secret in any entry, then
    /// each key, then their `kid`s. A key that can't be read is left out with its reason; the set
    /// is refused if none is left, or if what is left can't be told apart by `kid`.
    pub fn read_public(source: &[u8]) -> Result<Self, JwkSetErrors> {
        let entries = entries(source)?;

        no_secret_members(&entries)?;

        Self::from_entries(entries, Jwk::<Public>::from_members)
    }
}

impl JwkSet<Secret> {
    /// A JWK Set of secrets (RFC 7517 Appendix A.3), as from a configuration of yours, never from a
    /// `jwks_uri`: its shape, then no asymmetric key in any entry, then each key, then their
    /// `kid`s. As in a published set, a key that can't be read is left out with its reason, and
    /// the set is refused if none is left, or if what is left can't be told apart by `kid`.
    ///
    /// It can't be published: [`publish`](JwkSet::publish) takes public keys only.
    pub fn read_secret(source: &[u8]) -> Result<Self, JwkSetErrors> {
        let entries = entries(source)?;

        no_asymmetric_keys(&entries)?;

        Self::from_entries(entries, Jwk::<Secret>::from_members)
    }
}

impl<M> JwkSet<M>
where
    M: JwkHolds,
{
    /// Each entry read as a key of `M`, in order: one that can't be read is left out with its
    /// reason, the set refused if none is left or if their `kid`s don't tell them apart.
    fn from_entries<R>(entries: Vec<ScrubbedMembers>, read: R) -> Result<Self, JwkSetErrors>
    where
        R: Fn(ScrubbedMembers) -> Result<Jwk<M>, JwkErrors>,
    {
        let mut keys = Vec::with_capacity(entries.len());

        let mut discarded = Vec::with_capacity(entries.len());

        for (index, entry) in entries.into_iter().enumerate() {
            match read(entry) {
                Ok(jwk) => keys.push((index, jwk)),

                Err(error) => discarded.push(DiscardedKey::new(index, error)),
            }
        }

        if keys.is_empty() {
            return Err(match discarded.first() {
                Some(&first) => JwkSetErrors::NoUsableKey(first),

                None => JwkSetErrors::Empty,
            });
        }

        kids(&keys)?;

        Ok(Self {
            keys: keys.into_iter().map(|(_, jwk)| jwk).collect(),
            discarded,
        })
    }
}
