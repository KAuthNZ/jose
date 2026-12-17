use super::is_string_or_uri;

#[test]
fn a_value_with_no_colon_is_any_string() {
    for value in ["a b", "caf\u{e9}"] {
        assert!(is_string_or_uri(value), "{value:?}");
    }
}

/// Where the URL Standard of WHATWG parts from RFC 3986: a parser of the first would get each of
/// these the other way around.
#[test]
fn with_a_colon_it_is_a_uri_by_rfc_3986() {
    for value in [
        " https://as.example",
        "https://as\n.example",
        "urn:a b",
        "mailto:caf\u{e9}@as.example",
        "https://as.example/%zz",
        "urn:x#a#b",
    ] {
        assert!(!is_string_or_uri(value), "{value:?}");
    }

    assert!(is_string_or_uri("https://as.example:99999999/"));
}
