use std::slice;

use serde_json::Value;

use super::errors::AudErrors;

use crate::jwt::claims::string_or_uri::is_string_or_uri;

/// `aud` (RFC 7519 §4.1.3): one StringOrURI or an array of them, each compared byte by byte.
///
/// The two forms are kept apart because a profile can take only one: a client assertion in
/// FAPI 2.0 carries the issuer identifier as a string, not as an array of one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Audience {
    /// Never empty, and none of its values is.
    Many(Vec<String>),

    Single(String),
}

impl Audience {
    pub fn single<V>(value: V) -> Result<Self, AudErrors>
    where
        V: Into<String>,
    {
        let value = value.into();

        Self::validate(&value)?;

        Ok(Self::Single(value))
    }

    /// Written as an array even with one value: [`single`](Self::single) is the string.
    pub fn many<I, V>(values: I) -> Result<Self, AudErrors>
    where
        I: IntoIterator<Item = V>,
        V: Into<String>,
    {
        let values: Vec<String> = values.into_iter().map(Into::into).collect();

        if values.is_empty() {
            return Err(AudErrors::Empty);
        }

        for value in &values {
            Self::validate(value)?;
        }

        Ok(Self::Many(values))
    }

    /// Every value, whatever form `aud` had.
    pub fn values(&self) -> &[String] {
        match self {
            Self::Many(values) => values,

            Self::Single(value) => slice::from_ref(value),
        }
    }

    /// The value of `aud` as it came in a token. An empty array or an empty string identifies no
    /// one, so both are refused here instead of failing later as a mismatch.
    pub(crate) fn read(value: Value) -> Result<Self, AudErrors> {
        match value {
            Value::String(value) => Self::single(value),

            Value::Array(items) => Self::many(
                items
                    .into_iter()
                    .map(|item| match item {
                        Value::String(value) => Ok(value),

                        _ => Err(AudErrors::WrongType),
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),

            _ => Err(AudErrors::WrongType),
        }
    }

    fn validate(value: &str) -> Result<(), AudErrors> {
        if value.is_empty() {
            return Err(AudErrors::Empty);
        }

        if !is_string_or_uri(value) {
            return Err(AudErrors::NotAUri);
        }

        Ok(())
    }
}
