use crate::jwa::Curve;

use crate::jwa::KeyType;

/// What a key read from a JWK is, as far as choosing its algorithms goes: the family, with its
/// curve or, for a symmetric key, its size. Given by the key, so each family says only what it
/// has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyShape {
    /// `len` in bytes.
    Oct {
        len: usize,
    },

    Rsa,

    Ec(Curve),

    Okp(Curve),

    /// `len` in bytes, of `pub`: an AKP key says nothing else of its algorithm (RFC 9964 §3).
    #[cfg(feature = "ml-dsa")]
    Akp {
        len: usize,
    },
}

impl KeyShape {
    pub(crate) fn kty(self) -> KeyType {
        match self {
            Self::Ec(_) => KeyType::Ec,

            Self::Okp(_) => KeyType::Okp,

            Self::Oct { .. } => KeyType::Oct,

            Self::Rsa => KeyType::Rsa,

            #[cfg(feature = "ml-dsa")]
            Self::Akp { .. } => KeyType::Akp,
        }
    }

    /// `None` for a family without curves.
    pub(crate) fn crv(self) -> Option<Curve> {
        match self {
            Self::Ec(crv) | Self::Okp(crv) => Some(crv),

            Self::Oct { .. } => None,

            Self::Rsa => None,

            #[cfg(feature = "ml-dsa")]
            Self::Akp { .. } => None,
        }
    }

    /// `None` for a family whose key is not a bare secret.
    pub(crate) fn secret_len(self) -> Option<usize> {
        match self {
            Self::Oct { len } => Some(len),

            Self::Ec(_) | Self::Okp(_) => None,

            Self::Rsa => None,

            #[cfg(feature = "ml-dsa")]
            Self::Akp { .. } => None,
        }
    }

    /// `None` for a family whose public key is not sized by its algorithm but by a member, as a
    /// curve or a modulus.
    pub(crate) fn public_len(self) -> Option<usize> {
        match self {
            #[cfg(feature = "ml-dsa")]
            Self::Akp { len } => Some(len),

            Self::Oct { .. } | Self::Rsa | Self::Ec(_) | Self::Okp(_) => None,
        }
    }
}
