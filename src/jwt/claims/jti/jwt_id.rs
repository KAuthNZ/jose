use serde_json::Value;

use super::errors::JtiErrors;

/// `jti` (RFC 7519 §4.1.7): a string compared byte by byte, not a StringOrURI, so a `:` asks
/// nothing of it. Never empty: stricter than the RFC, since an empty string identifies nothing.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct JwtId(String);

impl JwtId {
    pub fn new<V>(value: V) -> Result<Self, JtiErrors>
    where
        V: Into<String>,
    {
        let value = value.into();

        if value.is_empty() {
            return Err(JtiErrors::Empty);
        }

        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The value of `jti` as it came in a token.
    pub(crate) fn read(value: Value) -> Result<Self, JtiErrors> {
        match value {
            Value::String(value) => Self::new(value),

            _ => Err(JtiErrors::WrongType),
        }
    }
}
