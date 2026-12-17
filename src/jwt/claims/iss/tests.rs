use super::Issuer;

use super::IssErrors;

#[test]
fn an_empty_issuer_is_refused() {
    assert_eq!(Issuer::new(""), Err(IssErrors::Empty));
}

#[test]
fn with_a_colon_it_must_be_a_uri() {
    assert_eq!(Issuer::new("12:34"), Err(IssErrors::NotAUri));

    assert!(Issuer::new("https://as.example").is_ok());

    assert!(Issuer::new("as").is_ok());
}
