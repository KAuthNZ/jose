use crate::jwk::KidErrors;

use crate::jwk::JwkErrors;

use crate::header::AlgErrors;

use crate::header::B64Errors;

use crate::header::CtyErrors;

use crate::header::TypErrors;

use crate::header::CritErrors;

use crate::header::HeaderErrors;

use crate::header::HeaderDecodingErrors;

/// Why the protected header was refused when read, by the owner of the rule. Each serialization
/// flattens it into its own error, so none is three levels deep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderReadErrors {
    Decoding(HeaderDecodingErrors),

    Header(HeaderErrors),

    Alg(AlgErrors),

    Crit(CritErrors),

    B64(B64Errors),

    Typ(TypErrors),

    Cty(CtyErrors),

    Kid(KidErrors),

    Jwk(JwkErrors),
}

impl From<HeaderDecodingErrors> for HeaderReadErrors {
    fn from(error: HeaderDecodingErrors) -> Self {
        Self::Decoding(error)
    }
}

impl From<HeaderErrors> for HeaderReadErrors {
    fn from(error: HeaderErrors) -> Self {
        Self::Header(error)
    }
}

impl From<AlgErrors> for HeaderReadErrors {
    fn from(error: AlgErrors) -> Self {
        Self::Alg(error)
    }
}

impl From<CritErrors> for HeaderReadErrors {
    fn from(error: CritErrors) -> Self {
        Self::Crit(error)
    }
}

impl From<B64Errors> for HeaderReadErrors {
    fn from(error: B64Errors) -> Self {
        Self::B64(error)
    }
}

impl From<TypErrors> for HeaderReadErrors {
    fn from(error: TypErrors) -> Self {
        Self::Typ(error)
    }
}

impl From<CtyErrors> for HeaderReadErrors {
    fn from(error: CtyErrors) -> Self {
        Self::Cty(error)
    }
}

impl From<KidErrors> for HeaderReadErrors {
    fn from(error: KidErrors) -> Self {
        Self::Kid(error)
    }
}

impl From<JwkErrors> for HeaderReadErrors {
    fn from(error: JwkErrors) -> Self {
        Self::Jwk(error)
    }
}
