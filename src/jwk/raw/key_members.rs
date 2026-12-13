use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::jwk::constants::KEY_MEMBERS;

use super::take::take_string;

use super::take::take_strings;

use super::errors::RawJwkErrors;

use super::scrubbed_members::ScrubbedMembers;

#[cfg(feature = "x509")]
use super::certificate_members::CertificateMembers;

/// The registered key members of one JWK, each a string as it came, of any `kty`: which ones
/// belong to the key, and what they say, is decided when the key is classified. Every value is
/// wiped on drop, the public ones too, since this doesn't know which are secret.
///
/// With them its `x5c`, the key again, as the certificates that carry it (RFC 7517 §4.7,
/// Appendix B), judged in each mode as the rest of the material is, and the `x5t#S256` beside it;
/// one with no `x5c` has no certificate here to be the hash of, so it is dropped here. Without the
/// feature `x509` nothing compares either with the key, so both are dropped here.
pub(in crate::jwk) struct KeyMembers {
    family: BTreeMap<&'static str, Zeroizing<String>>,

    #[cfg(feature = "x509")]
    certificates: Option<CertificateMembers>,
}

impl KeyMembers {
    pub(super) fn take_from(members: &mut ScrubbedMembers) -> Result<Self, RawJwkErrors> {
        // Keys of more than two primes are not read (RFC 7518 §6.3.2.7).
        if members.contains_key("oth") {
            return Err(RawJwkErrors::UnsupportedMember("oth"));
        }

        let mut taken = BTreeMap::new();

        for name in KEY_MEMBERS {
            if let Some(value) = take_string(members, name)? {
                taken.insert(name, Zeroizing::new(value));
            }
        }

        let x5c = take_strings(members, "x5c")?;

        let x5t_s256 = take_string(members, "x5t#S256")?;

        #[cfg(not(feature = "x509"))]
        drop((x5c, x5t_s256));

        Ok(Self {
            family: taken,

            #[cfg(feature = "x509")]
            certificates: x5c.map(|x5c| CertificateMembers { x5c, x5t_s256 }),
        })
    }

    pub(in crate::jwk) fn take(&mut self, name: &str) -> Option<Zeroizing<String>> {
        self.family.remove(name)
    }

    /// The names still here.
    pub(in crate::jwk) fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.family.keys().copied()
    }

    /// Only with `x509`: whether it came with an `x5c`, which a mode with no public key refuses.
    #[cfg(feature = "x509")]
    pub(in crate::jwk) fn has_x5c(&self) -> bool {
        self.certificates.is_some()
    }

    /// Only with `x509`: its `x5c` apart, with the `x5t#S256` beside it, for the mode that
    /// compares them with the key, and the members of its family left to classify.
    #[cfg(feature = "x509")]
    pub(in crate::jwk) fn take_x5c(mut self) -> (Option<CertificateMembers>, Self) {
        (self.certificates.take(), self)
    }
}
