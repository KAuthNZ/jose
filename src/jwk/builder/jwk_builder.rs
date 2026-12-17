use crate::key::Key;

use crate::key::Holds;

use crate::jwk::members::KeyOp;

/// A JWK being built from a [`Key`]: the key and what is chosen for it, its `kid` and its
/// `key_ops`. Everything else is the key's type. Nothing is judged until it is built.
///
/// Only from [`Jwk::from_key`](crate::jwk::Jwk::from_key).
///
/// Without `Debug`, as [`Key`]: a private or secret one holds a secret.
pub struct JwkBuilder<M>
where
    M: Holds,
{
    pub(super) key: Key<M>,

    pub(super) kid: Option<String>,

    pub(super) key_ops: Option<Vec<KeyOp>>,
}
