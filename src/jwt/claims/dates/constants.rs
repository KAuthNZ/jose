/// 9999-12-31T23:59:59Z, the last second RFC 3339 can write.
pub(super) const MAX_NUMERIC_DATE: u64 = 253_402_300_799;

/// Five minutes: RFC 7519 §4.1.4 and §4.1.5 allow "some small leeway, usually no more than a few
/// minutes, to account for clock skew".
pub(super) const MAX_LEEWAY: u64 = 300;
