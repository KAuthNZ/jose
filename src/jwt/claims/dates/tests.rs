use super::Delay;

use super::Leeway;

use super::Lifetime;

use serde_json::json;

use super::NumericDate;

use std::time::Duration;

use super::DelayErrors;

use super::LeewayErrors;

use super::LifetimeErrors;

use super::NumericDateErrors;

use super::constants::MAX_LEEWAY;

use super::constants::MAX_NUMERIC_DATE;

/// Parsed the way the claims set will be, so the number keeps the form it was written in.
fn read(text: &str) -> Result<NumericDate, NumericDateErrors> {
    NumericDate::read(serde_json::from_str(text).unwrap())
}

#[test]
fn the_epoch_and_the_end_of_9999_are_the_bounds() {
    assert_eq!(read("0").map(NumericDate::as_secs), Ok(0));

    assert_eq!(
        read("253402300799").map(NumericDate::as_secs),
        Ok(MAX_NUMERIC_DATE)
    );

    assert_eq!(read("253402300800"), Err(NumericDateErrors::OutOfRange));
}

#[test]
fn a_fraction_or_an_exponent_is_not_an_integer() {
    for text in ["1700000000.5", "1700000000.0", "1.7e9"] {
        assert_eq!(read(text), Err(NumericDateErrors::NotAnInteger), "{text}");
    }
}

#[test]
fn a_date_before_the_epoch_is_refused() {
    assert_eq!(read("-1"), Err(NumericDateErrors::Negative));
}

#[test]
fn a_number_too_big_for_a_u64_is_out_of_range() {
    assert_eq!(
        read("18446744073709551616"),
        Err(NumericDateErrors::OutOfRange)
    );
}

#[test]
fn a_number_written_as_a_string_is_not_a_date() {
    assert_eq!(
        NumericDate::read(json!("1700000000")),
        Err(NumericDateErrors::WrongType)
    );
}

/// RFC 7519 §4.1.4 and §4.1.5: "some small leeway, usually no more than a few minutes", five at
/// most here, in whole seconds as a NumericDate is: more or a fraction is refused, never lowered or
/// truncated.
#[test]
fn a_leeway_is_whole_seconds_up_to_five_minutes() {
    assert_eq!(
        Leeway::new(Duration::from_secs(MAX_LEEWAY)).map(Leeway::as_secs),
        Ok(MAX_LEEWAY)
    );

    assert_eq!(
        Leeway::new(Duration::from_secs(MAX_LEEWAY + 1)),
        Err(LeewayErrors::TooLong)
    );

    assert_eq!(
        Leeway::new(Duration::from_millis(1_500)),
        Err(LeewayErrors::NotWholeSeconds)
    );
}

/// Whole seconds, as a NumericDate is, and never zero, which would make its `exp` its `iat`: a
/// token never valid (RFC 7519 §4.1.4).
#[test]
fn a_lifetime_is_whole_seconds_and_never_zero() {
    assert_eq!(Lifetime::new(Duration::ZERO), Err(LifetimeErrors::Zero));

    assert_eq!(
        Lifetime::new(Duration::from_millis(1_500)),
        Err(LifetimeErrors::NotWholeSeconds)
    );
}

/// Whole seconds, as a NumericDate is. Zero is taken, unlike a lifetime: an `nbf` equal to its
/// `iat` is a token valid as soon as it is issued (RFC 7519 §4.1.5), never one never valid.
#[test]
fn a_delay_is_whole_seconds_and_may_be_zero() {
    assert!(Delay::new(Duration::ZERO).is_ok());

    assert_eq!(
        Delay::new(Duration::from_millis(1_500)),
        Err(DelayErrors::NotWholeSeconds)
    );
}
