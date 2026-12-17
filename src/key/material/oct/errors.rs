use std::fmt;

/// Why the material of a symmetric key was refused: what the key is, whatever it was written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OctKeyErrors {
    /// A secret of no bytes: no algorithm has a key of size 0.
    Empty,
}

impl fmt::Display for OctKeyErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "the secret is empty",
        })
    }
}

impl std::error::Error for OctKeyErrors {}
