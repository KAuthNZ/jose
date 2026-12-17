use iri_string::types::UriStr;

/// StringOrURI (RFC 7519 §2): any string, except that one with a `:` MUST be a URI, by the grammar
/// of RFC 3986 §3.
pub(crate) fn is_string_or_uri(value: &str) -> bool {
    !value.contains(':') || UriStr::new(value).is_ok()
}
