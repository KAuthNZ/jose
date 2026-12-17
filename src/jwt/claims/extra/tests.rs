use std::borrow::Cow;

use serde_json::Map;

use serde_json::json;

use serde_json::Value;

use super::ClaimName;

use super::ExtraClaimErrors;

use super::validate::validate_extra_claim;

use crate::json::parse_object_deep;

use super::constants::MAX_CLAIM_DEPTH;

/// One claim, with none set before it.
fn alone(name: &'static str, value: Value) -> Result<(), ExtraClaimErrors> {
    validate_extra_claim(&Cow::Borrowed(name), &value, &Map::new())
}

fn nested(levels: usize) -> Value {
    (0..levels).fold(json!(1), |inner, _| json!([inner]))
}

#[test]
fn every_name_of_rfc_7519_section_4_1_is_refused() {
    // Written out again on purpose: a loop over `REGISTERED_CLAIMS` can't see one missing.
    for name in ["iss", "sub", "aud", "exp", "nbf", "iat", "jti"] {
        assert_eq!(
            alone(name, json!(1)),
            Err(ExtraClaimErrors::Registered(ClaimName::Static(name))),
            "{name}"
        );
    }
}

#[test]
fn registered_names_are_case_sensitive() {
    assert_eq!(alone("ISS", json!(1)), Ok(()));
}

#[test]
fn a_name_that_is_empty_or_not_visible_ascii_is_refused() {
    assert_eq!(alone("", json!(1)), Err(ExtraClaimErrors::EmptyName));

    assert_eq!(
        alone("\u{202e}pxe", json!(1)),
        Err(ExtraClaimErrors::CharNotAllowedInName(ClaimName::Static(
            "\u{202e}pxe"
        )))
    );
}

#[test]
fn a_name_set_twice_is_refused_whatever_way_it_came() {
    let mut set = Map::new();

    set.insert("tenant".to_owned(), json!("a"));

    assert_eq!(
        validate_extra_claim(&Cow::Owned("tenant".to_owned()), &json!("b"), &set),
        Err(ExtraClaimErrors::Duplicate(ClaimName::Dynamic))
    );
}

#[test]
fn a_name_made_at_run_time_is_never_repeated_in_the_error() {
    let error =
        validate_extra_claim(&Cow::Owned("iss".to_owned()), &json!(1), &Map::new()).unwrap_err();

    assert_eq!(error, ExtraClaimErrors::Registered(ClaimName::Dynamic));

    assert!(!error.to_string().contains("iss"), "{error}");
}

#[test]
fn a_name_given_as_static_is_escaped_in_the_error() {
    let error = ExtraClaimErrors::CharNotAllowedInName(ClaimName::Static("\u{202e}pxe"));

    assert!(error.to_string().is_ascii(), "{error}");
}

#[test]
fn a_claim_that_is_null_is_refused_and_a_null_inside_one_is_kept() {
    assert_eq!(
        alone("cnf", Value::Null),
        Err(ExtraClaimErrors::Null(ClaimName::Static("cnf")))
    );

    assert_eq!(alone("cnf", json!({ "jkt": null })), Ok(()));
}

#[test]
fn the_depth_limit_is_the_one_the_crate_reads_back() {
    for (levels, fits) in [(MAX_CLAIM_DEPTH, true), (MAX_CLAIM_DEPTH + 1, false)] {
        let value = nested(levels);

        let payload = serde_json::to_vec(&json!({ "a": value.clone() })).unwrap();

        assert_eq!(
            parse_object_deep(&payload, usize::MAX).is_ok(),
            fits,
            "{levels}"
        );

        assert_eq!(alone("a", value).is_ok(), fits, "{levels}");
    }
}

#[test]
fn objects_count_as_levels_too() {
    let value = (0..=MAX_CLAIM_DEPTH).fold(json!(1), |inner, _| json!({ "k": inner }));

    assert_eq!(
        alone("a", value),
        Err(ExtraClaimErrors::TooDeep(ClaimName::Static("a")))
    );
}
