use std::time::Duration;

use super::constants::MAX_LEEWAY;

use super::leeway_errors::LeewayErrors;

/// How long past its `exp` and before its `nbf` a token is still taken, for the clock of who
/// issued it and yours to differ (RFC 7519 §4.1.4, §4.1.5). None unless one is given.
///
/// Whole seconds up to five minutes, so nothing is truncated and a date it is added to can't
/// overflow a `u64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Leeway(u64);

impl Leeway {
    pub(crate) fn new(span: Duration) -> Result<Self, LeewayErrors> {
        if span > Duration::from_secs(MAX_LEEWAY) {
            return Err(LeewayErrors::TooLong);
        }

        if span.subsec_nanos() != 0 {
            return Err(LeewayErrors::NotWholeSeconds);
        }

        Ok(Self(span.as_secs()))
    }

    pub(crate) fn as_secs(self) -> u64 {
        self.0
    }
}
