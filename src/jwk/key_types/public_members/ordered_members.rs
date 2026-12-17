use std::collections::BTreeMap;

use crate::json::write_object;

use crate::jwa::KeyType;

/// The members a public key is made of and nothing else (RFC 7638 §3.2): `kty` and the ones of
/// its family, never `kid` or `use`, and `alg` only where the key itself has one: AKP (RFC 9964
/// §3, §6). Written from the key, not copied from what was read, so one key has one writing.
///
/// A `BTreeMap`, because `&str` orders by bytes, which in UTF-8 is the order of the code points
/// RFC 7638 §3.3 sorts the names in. Not left to `serde_json`, whose `preserve_order` feature
/// another crate of the build could turn on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicMembers {
    members: BTreeMap<&'static str, String>,
}

impl PublicMembers {
    pub(in crate::jwk) fn new(kty: KeyType) -> Self {
        Self {
            members: BTreeMap::from([("kty", kty.name().to_owned())]),
        }
    }

    /// Only names written in this crate, one per member of the family.
    pub(in crate::jwk) fn with(mut self, name: &'static str, value: String) -> Self {
        self.members.insert(name, value);

        self
    }

    /// In the order of their names.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&'static str, &str)> {
        self.members
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
    }

    /// Moved out, not copied: for the private members of the same key, which start from these.
    pub(in crate::jwk) fn into_members(self) -> impl Iterator<Item = (&'static str, String)> {
        self.members.into_iter()
    }

    /// The JSON RFC 7638 §3 hashes: the members in order, no whitespace, each name and value a
    /// JSON string.
    ///
    /// What is hashed, not what is published: a JWK to publish is
    /// [`Jwk::to_public_json`](crate::jwk::Jwk::to_public_json).
    pub(crate) fn thumbprint_json(&self) -> String {
        write_object(&self.members)
    }
}
