use std::time::Duration;

use super::errors::NumericDateErrors;

use super::numeric_date::NumericDate;

use super::lifetime_errors::LifetimeErrors;

/// How long a token is valid from when it starts to be: its `exp` that long after its `nbf`, or its
/// `iat` without one (RFC 7519 §4.1.4, §4.1.5, §4.1.6). Whole seconds, as a NumericDate is, and
/// never zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Lifetime(u64);

impl Lifetime {
    pub(crate) fn new(span: Duration) -> Result<Self, LifetimeErrors> {
        if span.is_zero() {
            return Err(LifetimeErrors::Zero);
        }

        if span.subsec_nanos() != 0 {
            return Err(LifetimeErrors::NotWholeSeconds);
        }

        Ok(Self(span.as_secs()))
    }

    /// The `exp` this long after `start`. One past 9999 is out of range, even one past what a `u64`
    /// holds: never wrapped around to a date that already came.
    pub(crate) fn after(self, start: NumericDate) -> Result<NumericDate, NumericDateErrors> {
        start
            .as_secs()
            .checked_add(self.0)
            .map_or(Err(NumericDateErrors::OutOfRange), NumericDate::new)
    }
}
