use std::time::Duration;

use super::errors::NumericDateErrors;

use super::delay_errors::DelayErrors;

use super::numeric_date::NumericDate;

/// How long after its `iat` a token starts to be valid: its `nbf` that long after it (RFC 7519
/// §4.1.5, §4.1.6). Whole seconds, as a NumericDate is. Zero is the `iat` itself, a token valid as
/// soon as it is issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Delay(u64);

impl Delay {
    pub(crate) fn new(span: Duration) -> Result<Self, DelayErrors> {
        if span.subsec_nanos() != 0 {
            return Err(DelayErrors::NotWholeSeconds);
        }

        Ok(Self(span.as_secs()))
    }

    /// The `nbf` this long after `iat`. One past 9999 is out of range, even one past what a `u64`
    /// holds: never wrapped around to a date that already came.
    pub(crate) fn after(self, iat: NumericDate) -> Result<NumericDate, NumericDateErrors> {
        iat.as_secs()
            .checked_add(self.0)
            .map_or(Err(NumericDateErrors::OutOfRange), NumericDate::new)
    }
}
