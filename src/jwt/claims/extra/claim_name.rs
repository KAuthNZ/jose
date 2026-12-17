use std::fmt;

use std::borrow::Cow;

/// Which extra claim an error is about. A name given as `&'static str` is yours and is carried,
/// escaped; one made at run time may have come from outside, so it is not repeated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimName {
    Static(&'static str),

    Dynamic,
}

impl ClaimName {
    // The variant is the point: a `&str` would lose whether the name was yours.
    #[allow(clippy::ptr_arg)]
    pub(crate) fn of(name: &Cow<'static, str>) -> Self {
        match name {
            Cow::Borrowed(name) => Self::Static(name),

            Cow::Owned(_) => Self::Dynamic,
        }
    }
}

impl fmt::Display for ClaimName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(name) => write!(f, "{name:?}"),

            Self::Dynamic => f.write_str("a claim named at run time"),
        }
    }
}
