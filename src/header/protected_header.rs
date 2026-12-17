use std::collections::HashSet;

use crate::jwk::Kid;

use crate::jwk::KidErrors;

use crate::header::extra::ExtraParamErrors;

use crate::header::errors::HeaderErrors;

use crate::header::constants::RESERVED_HEADER_PARAMS;
use crate::header::visible_ascii::is_visible_ascii;

/// What the caller puts in the protected header, or requires of it when verifying. `alg` is not
/// here: it comes from the key. Neither are `b64` and its `crit` entry: they come from the
/// serialization.
///
/// `pub` only so that the sealed trait of the signing targets can name it: its module can't be
/// named from outside the crate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProtectedHeader {
    pub(crate) typ: Option<&'static str>,

    pub(crate) cty: Option<&'static str>,

    pub(crate) kid: Option<String>,

    pub(crate) jku: Option<String>,

    pub(crate) x5u: Option<String>,

    /// DER certificates. Encoded with standard base64, not base64url (RFC 7515 §4.1.6).
    pub(crate) x5c: Option<Vec<Vec<u8>>>,

    pub(crate) x5t: Option<[u8; 20]>,

    pub(crate) x5t_s256: Option<[u8; 32]>,

    /// The names marked critical, each with its `extra` entry. The ones a received token lists
    /// are kept by its header, never here.
    pub(crate) crit: Vec<&'static str>,

    /// A `Vec` and not a map, so that a repeated name is refused when signing instead of
    /// silently overwritten.
    pub(crate) extra: Vec<(&'static str, String)>,
}

impl ProtectedHeader {
    /// Every rule on what the caller set. `crit` needs none of its own: it only holds names
    /// pushed together with their `extra` entry. The `kid` follows the rules of a JWK's own, so
    /// this crate never signs one it would refuse to read. The error is the one of whoever signs:
    /// this module only knows the three owners of the rules.
    pub(crate) fn validate<E>(&self) -> Result<(), E>
    where
        E: From<HeaderErrors> + From<ExtraParamErrors> + From<KidErrors>,
    {
        if let Some(kid) = &self.kid {
            Kid::read(kid.clone())?;
        }

        if self.jku.as_deref().is_some_and(|url| !is_https(url)) {
            return Err(HeaderErrors::InvalidParam("jku").into());
        }

        if self.x5u.as_deref().is_some_and(|url| !is_https(url)) {
            return Err(HeaderErrors::InvalidParam("x5u").into());
        }

        if let Some(chain) = &self.x5c
            && (chain.is_empty() || chain.iter().any(Vec::is_empty))
        {
            return Err(HeaderErrors::InvalidParam("x5c").into());
        }

        let mut seen = HashSet::with_capacity(self.extra.len());

        for &(name, _) in &self.extra {
            if name.is_empty() {
                return Err(ExtraParamErrors::EmptyName.into());
            }

            if !is_visible_ascii(name) {
                return Err(ExtraParamErrors::CharNotAllowedInName(name).into());
            }

            if RESERVED_HEADER_PARAMS.contains(&name) {
                return Err(ExtraParamErrors::Reserved(name).into());
            }

            if !seen.insert(name) {
                return Err(ExtraParamErrors::Duplicate(name).into());
            }
        }

        Ok(())
    }
}

/// Lowercase scheme only, then an authority that is not empty, and nothing a reader would not
/// see: visible ASCII only, as for a custom name.
fn is_https(url: &str) -> bool {
    url.strip_prefix("https://").is_some_and(|rest| {
        is_visible_ascii(rest)
            && rest
                .split(['/', '?', '#'])
                .next()
                .is_some_and(|authority| !authority.is_empty())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq)]
    enum Refused {
        Header(HeaderErrors),

        Extra(ExtraParamErrors),

        Kid(KidErrors),
    }

    impl From<HeaderErrors> for Refused {
        fn from(error: HeaderErrors) -> Self {
            Self::Header(error)
        }
    }

    impl From<ExtraParamErrors> for Refused {
        fn from(error: ExtraParamErrors) -> Self {
            Self::Extra(error)
        }
    }

    impl From<KidErrors> for Refused {
        fn from(error: KidErrors) -> Self {
            Self::Kid(error)
        }
    }

    fn validate(header: ProtectedHeader) -> Result<(), Refused> {
        header.validate()
    }

    #[test]
    fn a_kid_the_reader_of_this_crate_refuses_is_never_signed() {
        for (kid, expected) in [
            (String::new(), KidErrors::Empty),
            (" k1".to_owned(), KidErrors::SpaceAtEdge),
            ("k1 ".to_owned(), KidErrors::SpaceAtEdge),
            ("k\n1".to_owned(), KidErrors::NotPrintableAscii),
            ("k\u{200b}1".to_owned(), KidErrors::NotPrintableAscii),
            ("k".repeat(257), KidErrors::TooLong),
        ] {
            let header = ProtectedHeader {
                kid: Some(kid),
                ..ProtectedHeader::default()
            };

            assert_eq!(validate(header), Err(Refused::Kid(expected)));
        }
    }

    #[test]
    fn jku_and_x5u_are_https_with_an_authority_and_nothing_hidden() {
        for url in [
            "https://example.com",
            "https://example.com/jwks",
            "https://example.com:8443/jwks?tenant=a#k1",
        ] {
            let jku = ProtectedHeader {
                jku: Some(url.to_owned()),
                ..ProtectedHeader::default()
            };

            let x5u = ProtectedHeader {
                x5u: Some(url.to_owned()),
                ..ProtectedHeader::default()
            };

            assert_eq!(validate(jku), Ok(()), "{url}");
            assert_eq!(validate(x5u), Ok(()), "{url}");
        }

        for url in [
            "",
            "http://example.com",
            "HTTPS://example.com",
            "https://",
            "https:///jwks",
            "https://?x",
            "https://#k1",
            "https://example.com/a b",
            "https://example.com\n",
            "https://\u{202e}moc.elpmaxe",
            "https://exаmple.com",
        ] {
            let jku = ProtectedHeader {
                jku: Some(url.to_owned()),
                ..ProtectedHeader::default()
            };

            let x5u = ProtectedHeader {
                x5u: Some(url.to_owned()),
                ..ProtectedHeader::default()
            };

            assert_eq!(
                validate(jku),
                Err(Refused::Header(HeaderErrors::InvalidParam("jku"))),
                "{url:?}"
            );
            assert_eq!(
                validate(x5u),
                Err(Refused::Header(HeaderErrors::InvalidParam("x5u"))),
                "{url:?}"
            );
        }
    }
}
