use zeroize::Zeroizing;

use crate::jwa::KeyType;

use std::collections::BTreeMap;

use super::super::public_members::PublicMembers;

/// The members a private or secret key is written with: `kty`, the public ones of its family and
/// the private ones, never `kid` or `use`, and `alg` only as in `PublicMembers`. Every value is wiped on drop, the public ones
/// too, as in `KeyMembers`. In the order of the names, as `PublicMembers`.
///
/// Without `Debug` on purpose: it holds a secret. Not `Clone` either.
pub struct PrivateMembers {
    members: BTreeMap<&'static str, Zeroizing<String>>,
}

impl PrivateMembers {
    /// Starts from the public members of the same key, moved into buffers wiped on drop.
    pub(in crate::jwk) fn of(public: PublicMembers) -> Self {
        Self {
            members: public
                .into_members()
                .map(|(name, value)| (name, Zeroizing::new(value)))
                .collect(),
        }
    }

    /// Of a key with no public side, as `oct`: its `kty` only.
    pub(in crate::jwk) fn new(kty: KeyType) -> Self {
        Self {
            members: BTreeMap::from([("kty", Zeroizing::new(kty.name().to_owned()))]),
        }
    }

    /// Only names written in this crate, one per member of the family.
    pub(in crate::jwk) fn with(mut self, name: &'static str, value: Zeroizing<String>) -> Self {
        self.members.insert(name, value);

        self
    }

    /// In the order of their names.
    pub(in crate::jwk) fn iter(&self) -> impl Iterator<Item = (&'static str, &str)> {
        self.members
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
    }
}
