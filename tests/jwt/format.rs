//! What is not a JWT, the Compact Serialization of a JWS whose payload is a claims set, is not read
//! as one: the JSON Serialization (RFC 8725bis §2.13, §3.14), a JWE (§2.3) and a nested JWT (§3.3).

use std::error::Error;

use super::support::key;

use kauthnz_jose::jws::Jws;

use kauthnz_jose::jwt::Jwt;

use super::support::token_with;

use kauthnz_jose::jws::ContentType;

use kauthnz_jose::jwt::JwtReadErrors;

use kauthnz_jose::jws::CompactErrors;

use kauthnz_jose::jwt::ClaimsReadErrors;

const CLAIMS: &str = r#"{"iss":"https://as.example","aud":"https://rs.example","sub":"admin"}"#;

/// The JWE of RFC 7516 A.3: A128KW and A128CBC-HS256, five segments.
const JWE: &str = concat!(
    "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0.",
    "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ.",
    "AxY8DCtDaGlsbGljb3RoZQ.",
    "KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY.",
    "U0m_YmjN04DJvceFICbCVQ"
);

/// RFC 7519 §5.2: what a nested JWT says it carries.
struct Nested;

impl ContentType for Nested {
    const CTY: &'static str = "JWT";
}

/// RFC 8725bis §2.13: a JWT verified in the JSON Serialization and read by splitting it as the
/// compact one let an attacker forge its claims. Here the flattened and the general one, made of
/// the segments of a JWT that is read, are not read at all.
#[test]
fn a_jwt_in_the_json_serialization_is_not_read() -> Result<(), Box<dyn Error>> {
    let token = token_with(CLAIMS)?;

    assert!(Jwt::verifier(&token).is_ok());

    let mut segments = token.split('.');

    let header = segments.next().ok_or("a header")?;

    let payload = segments.next().ok_or("a payload")?;

    let signature = segments.next().ok_or("a signature")?;

    for json in [
        format!(r#"{{"protected":"{header}","payload":"{payload}","signature":"{signature}"}}"#),
        format!(
            r#"{{"payload":"{payload}","signatures":[{{"protected":"{header}","signature":"{signature}"}}]}}"#
        ),
    ] {
        assert_eq!(
            Jwt::verifier(&json).err(),
            Some(JwtReadErrors::Token(CompactErrors::NotCompact)),
            "{json}"
        );
    }

    Ok(())
}

/// RFC 8725bis §2.3 and CVE-2023-51774: a verifier that does not tell a JWE from a JWS can take
/// a decryption for a signature. A JWE is not a JWT here.
#[test]
fn a_jwe_is_not_read_as_a_jwt() {
    assert_eq!(
        Jwt::verifier(JWE).err(),
        Some(JwtReadErrors::Token(CompactErrors::NotCompact))
    );
}

/// RFC 8725bis §3.3: a nested JWT has an outer and an inner signature, and both must be verified.
/// This crate does not open one: its payload is a JWT, not a claims set, so the claims inside are
/// never taken for the token's own.
#[test]
fn a_nested_jwt_is_not_taken_for_its_inner_claims() -> Result<(), Box<dyn Error>> {
    let inner = token_with(CLAIMS)?;

    let outer = Jws::signer()
        .compact()
        .headers()
        .cty::<Nested>()
        .payload(inner.as_str())
        .sign(&key()?)?;

    assert_eq!(
        Jwt::verifier(&outer).err(),
        Some(JwtReadErrors::Claims(ClaimsReadErrors::NotJson))
    );

    Ok(())
}
