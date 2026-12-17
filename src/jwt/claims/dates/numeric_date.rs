use std::time::SystemTime;

use serde_json::Value;

use super::errors::NumericDateErrors;

use super::constants::MAX_NUMERIC_DATE;

/// Seconds since 1970-01-01T00:00:00Z UTC, ignoring leap seconds (RFC 7519 §2): the value of
/// `exp`, `nbf` and `iat`.
///
/// Stricter than the RFC, which allows non-integer values and says nothing of negative ones: only
/// integers from the epoch to 9999-12-31T23:59:59Z are taken. Nothing is truncated, and with that
/// upper bound a leeway added to a date can't overflow a `u64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NumericDate(u64);

impl NumericDate {
    pub fn new(secs: u64) -> Result<Self, NumericDateErrors> {
        if secs > MAX_NUMERIC_DATE {
            return Err(NumericDateErrors::OutOfRange);
        }

        Ok(Self(secs))
    }

    /// The clock of the system. One before the epoch or after 9999 is refused: a clock that wrong
    /// does not judge a token.
    pub fn now() -> Result<Self, NumericDateErrors> {
        let secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| NumericDateErrors::Negative)?
            .as_secs();

        Self::new(secs)
    }

    pub fn as_secs(self) -> u64 {
        self.0
    }

    /// The value of `exp`, `nbf` or `iat` as it came in a token.
    ///
    /// serde_json keeps a number written with a fraction or an exponent as a float, so an integer
    /// is exactly one written as a plain integer. A float is still sorted by what it is: `1e300`
    /// is out of range and `-1.5` negative.
    pub(crate) fn read(value: Value) -> Result<Self, NumericDateErrors> {
        let Value::Number(number) = value else {
            return Err(NumericDateErrors::WrongType);
        };

        if let Some(secs) = number.as_u64() {
            return Self::new(secs);
        }

        match number.as_f64() {
            Some(secs) if secs > MAX_NUMERIC_DATE as f64 => Err(NumericDateErrors::OutOfRange),

            Some(secs) if secs < 0.0 => Err(NumericDateErrors::Negative),

            _ => Err(NumericDateErrors::NotAnInteger),
        }
    }
}
