//! Attacks on how the claims set is read: claims of the wrong type or `null` taken for absent,
//! arrays where a string or an object goes, and a name written twice.

use std::error::Error;

use super::support::refused;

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
