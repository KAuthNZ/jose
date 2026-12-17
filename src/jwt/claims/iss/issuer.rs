use serde_json::Value;

use super::errors::IssErrors;

use crate::jwt::claims::string_or_uri::is_string_or_uri;

/// `iss` (RFC 7519 §4.1.1): a StringOrURI, compared byte by byte. Never empty: stricter than the
/// RFC, since an empty string identifies nothing.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Issuer(String);

impl Issuer {
    pub fn new<V>(value: V) -> Result<Self, IssErrors>
    where
        V: Into<String>,
    {
        let value = value.into();

        if value.is_empty() {
            return Err(IssErrors::Empty);
        }

        if !is_string_or_uri(&value) {
            return Err(IssErrors::NotAUri);
        }

        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The value of `iss` as it came in a token.
    pub(crate) fn read(value: Value) -> Result<Self, IssErrors> {
        match value {
            Value::String(value) => Self::new(value),

            _ => Err(IssErrors::WrongType),
        }
    }
}
