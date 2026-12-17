use serde_json::json;

use super::Audience;

use super::AudErrors;

#[test]
fn each_form_is_kept_as_it_came() {
    assert_eq!(Audience::read(json!("rs")), Audience::single("rs"));

    assert_eq!(Audience::read(json!(["rs"])), Audience::many(["rs"]));
}

#[test]
fn an_empty_array_or_an_empty_value_in_it_is_refused() {
    for value in [json!([]), json!(["rs", ""])] {
        assert_eq!(
            Audience::read(value.clone()),
            Err(AudErrors::Empty),
            "{value}"
        );
    }
}

#[test]
fn a_value_that_is_not_a_string_has_the_wrong_type() {
    assert_eq!(Audience::read(json!(["rs", 1])), Err(AudErrors::WrongType));
}

#[test]
fn every_value_with_a_colon_must_be_a_uri() {
    assert_eq!(Audience::single("12:34"), Err(AudErrors::NotAUri));

    assert_eq!(
        Audience::read(json!(["https://rs.example", "12:34"])),
        Err(AudErrors::NotAUri)
    );
}
