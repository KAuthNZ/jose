use std::fmt;

/// `crit` as it came (RFC 7515 §4.1.11). Whether you understand what it lists is decided after
/// reading: by `extensions`, or when verifying for what nobody understood.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CritErrors {
    /// Not an array of strings.
    Invalid,

    /// An empty array.
    Empty,

    /// Lists a name RFC 7515 §4.1 registers.
    RegisteredParam,

    /// Lists the same name twice.
    Duplicate,

    /// Lists a name that is not in the header.
    MissingParam,
}

impl fmt::Display for CritErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "`crit` is not an array of strings",

            Self::Empty => "`crit` is empty",

            Self::RegisteredParam => "`crit` lists a parameter registered by JWS",

            Self::Duplicate => "`crit` lists a name twice",

            Self::MissingParam => "`crit` lists a parameter that is not in the header",
        })
    }
}

impl std::error::Error for CritErrors {}
