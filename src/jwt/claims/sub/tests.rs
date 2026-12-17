use super::Subject;

use super::SubErrors;

#[test]
fn an_empty_subject_is_refused() {
    assert_eq!(Subject::new(""), Err(SubErrors::Empty));
}

#[test]
fn with_a_colon_it_must_be_a_uri() {
    assert_eq!(Subject::new("12:34"), Err(SubErrors::NotAUri));

    assert!(Subject::new("urn:kauthnz:user:alice").is_ok());

    assert!(Subject::new("alice").is_ok());
}
