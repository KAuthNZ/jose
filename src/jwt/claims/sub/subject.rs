use serde_json::Value;

use super::errors::SubErrors;

use crate::jwt::claims::string_or_uri::is_string_or_uri;

/// `sub` (RFC 7519 §4.1.2): a StringOrURI, compared byte by byte. Never empty: stricter than the
/// RFC, since an empty string identifies nothing.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Subject(String);

impl Subject {
    pub fn new<V>(value: V) -> Result<Self, SubErrors>
    where
        V: Into<String>,
    {
        let value = value.into();

        if value.is_empty() {
            return Err(SubErrors::Empty);
        }

        if !is_string_or_uri(&value) {
            return Err(SubErrors::NotAUri);
        }

        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The value of `sub` as it came in a token.
    pub(crate) fn read(value: Value) -> Result<Self, SubErrors> {
        match value {
            Value::String(value) => Self::new(value),

            _ => Err(SubErrors::WrongType),
        }
    }
}
