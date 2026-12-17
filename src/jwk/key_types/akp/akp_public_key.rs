use super::decoding;

use crate::base64url;

use crate::jwa::KeyType;

use crate::jwk::key_types::Publishes;

use crate::jwk::key_types::PublicMembers;

use super::super::classification::ClassificationErrors;

/// The public key of an AKP JWK (RFC 9964 §3), `pub` decoded and nothing more: its bytes don't
/// say their algorithm. Fit keeps the algorithms of their length and the `alg` the JWK declared
/// chooses among them; the bind reads them for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AkpPublicKey {
    public: Vec<u8>,
}

impl AkpPublicKey {
    /// `pub` as it came in the JWK.
    pub(in crate::jwk) fn read(public: &str) -> Result<Self, ClassificationErrors> {
        Ok(Self {
            public: decoding::public(public)?,
        })
    }

    /// In bytes: what fit matches with the length each algorithm gives its public keys.
    pub(crate) fn public_len(&self) -> usize {
        self.public.len()
    }

    /// `pub` as it came, for the bind to read for its algorithm.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.public
    }
}

/// `kty` and `pub`. Not `alg`: these bytes don't know it. A JWK read unbound adds the one it
/// declared; a bound one, the one of its type.
impl Publishes for AkpPublicKey {
    fn public_members(&self) -> PublicMembers {
        PublicMembers::new(KeyType::Akp).with("pub", base64url::encode(&self.public))
    }
}
