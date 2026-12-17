//! Attacks on how the claims set is read: claims of the wrong type or `null` taken for absent,
//! arrays where a string or an object goes, and a name written twice.

use std::error::Error;

use super::support::refused;

use super::support::refused_bytes;

use kauthnz_jose::jwt::IssErrors;

use kauthnz_jose::jwt::ClaimsReadErrors;

use kauthnz_jose::jwt::NumericDateErrors;

#[test]
fn a_registered_claim_that_fails_to_read_is_refused_not_taken_for_absent()
-> Result<(), Box<dyn Error>> {
    // jsonwebtoken (Rust), CVE-2026-25537: a claim that failed to parse was taken for absent, so
    // `"exp": "1"` skipped the expiry check.
    for (claims, expected) in [
        (
            r#"{"exp":"1"}"#,
            ClaimsReadErrors::Exp(NumericDateErrors::WrongType),
        ),
        (
            r#"{"nbf":"9999999999"}"#,
            ClaimsReadErrors::Nbf(NumericDateErrors::WrongType),
        ),
        (
            r#"{"exp":null}"#,
            ClaimsReadErrors::Exp(NumericDateErrors::WrongType),
        ),
    ] {
        assert_eq!(refused(claims)?, Some(expected), "{claims}");
    }

    Ok(())
}

#[test]
fn an_iss_that_is_an_array_is_refused_even_with_the_real_issuer_in_it() -> Result<(), Box<dyn Error>>
{
    // fast-jwt, CVE-2025-30144: `iss: ["https://evil", "https://as.example"]` passed the check.
    assert_eq!(
        refused(r#"{"iss":["https://evil.example","https://as.example"]}"#)?,
        Some(ClaimsReadErrors::Iss(IssErrors::WrongType))
    );

    Ok(())
}

#[test]
fn a_payload_that_is_an_array_is_not_a_claims_set() -> Result<(), Box<dyn Error>> {
    // fast-jwt, CVE-2026-107723: with an array payload every claim check was skipped.
    assert_eq!(
        refused(r#"[{"exp":1}]"#)?,
        Some(ClaimsReadErrors::NotAnObject)
    );

    Ok(())
}

#[test]
fn a_name_written_twice_is_refused_at_any_depth() -> Result<(), Box<dyn Error>> {
    // Two parsers that keep a different one of the two read two different tokens: the `exp` of
    // RFC 7519 §4, and the `jkt` a DPoP proof is bound to (RFC 9449 §6).
    for claims in [
        r#"{"exp":1,"exp":9999999999}"#,
        r#"{"cnf":{"jkt":"attacker","jkt":"victim"}}"#,
    ] {
        assert_eq!(
            refused(claims)?,
            Some(ClaimsReadErrors::DuplicateClaims),
            "{claims}"
        );
    }

    Ok(())
}

/// RFC 8725bis §2.6 and §3.7: older JSON allowed UTF-16 and UTF-32, and one claims set could be
/// read two ways. Only UTF-8 is read, and without a byte order mark, as the header is.
#[test]
fn a_claims_set_not_in_utf8_is_refused() -> Result<(), Box<dyn Error>> {
    let text = r#"{"iss":"https://as.example"}"#;

    let utf16_le: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();

    let utf16_be: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();

    let utf32_le: Vec<u8> = text
        .chars()
        .flat_map(|c| u32::from(c).to_le_bytes())
        .collect();

    let utf32_be: Vec<u8> = text
        .chars()
        .flat_map(|c| u32::from(c).to_be_bytes())
        .collect();

    for (name, payload) in [
        (
            "UTF-8 with BOM",
            [&[0xef, 0xbb, 0xbf][..], text.as_bytes()].concat(),
        ),
        ("UTF-16 LE", utf16_le.clone()),
        ("UTF-16 BE", utf16_be.clone()),
        ("UTF-32 LE", utf32_le.clone()),
        ("UTF-32 BE", utf32_be),
        (
            "UTF-16 LE with BOM",
            [&[0xff, 0xfe][..], &utf16_le].concat(),
        ),
        (
            "UTF-16 BE with BOM",
            [&[0xfe, 0xff][..], &utf16_be].concat(),
        ),
        (
            "UTF-32 LE with BOM",
            [&[0xff, 0xfe, 0, 0][..], &utf32_le].concat(),
        ),
    ] {
        assert_eq!(
            refused_bytes(&payload)?,
            Some(ClaimsReadErrors::NotJson),
            "{name}"
        );
    }

    Ok(())
}
