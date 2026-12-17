/// The JSON Web Key Types registry (RFC 7518 §7.4.2, RFC 8037 §5, draft-ietf-cose-dilithium),
/// read by this library or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyType {
    Rsa,

    Ec,

    Oct,

    Okp,

    Akp,
}

impl KeyType {
    pub const ALL: [Self; 5] = [Self::Rsa, Self::Ec, Self::Oct, Self::Okp, Self::Akp];

    /// Exact and case-sensitive (RFC 7517 §4.1).
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kty| kty.name() == name)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Ec => "EC",

            Self::Akp => "AKP",

            Self::Oct => "oct",

            Self::Okp => "OKP",

            Self::Rsa => "RSA",
        }
    }

    /// Whether a JWK of this type must declare its `alg`, and writes it among the members of its
    /// key: AKP, whose members don't say their algorithm (RFC 9964 §3, §6).
    pub const fn requires_alg(self) -> bool {
        matches!(self, Self::Akp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_the_registered_ones() {
        let names: Vec<&str> = KeyType::ALL.into_iter().map(KeyType::name).collect();

        assert_eq!(names, ["RSA", "EC", "oct", "OKP", "AKP"]);
    }

    #[test]
    fn names_are_exact() {
        for name in [
            "",
            "ec",
            "Ec",
            "EC ",
            " EC",
            "EC\0",
            "EC\n",
            "E\u{0421}",
            "rsa",
            "Rsa",
            "OCT",
            "okp",
            "Okp",
            "akp",
            "none",
        ] {
            assert_eq!(KeyType::from_name(name), None, "{name:?}");
        }
    }
}
