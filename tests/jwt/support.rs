use std::error::Error;

use kauthnz_jose::jws::Jws;

use kauthnz_jose::jwt::Jwt;

use kauthnz_jose::key::Key;

use kauthnz_jose::jwa::Hs256;

use kauthnz_jose::key::Secret;

use kauthnz_jose::jwt::JwtReadErrors;

use kauthnz_jose::jwt::ClaimsReadErrors;

/// The key every token here is signed with.
pub(super) fn key() -> Result<Key<Secret<Hs256>>, Box<dyn Error>> {
    Ok(Key::from_bytes(&[0x2a; 32])?)
}

/// A compact JWS signed with a real key, whose payload is `claims` as it is written.
pub(super) fn token_with(claims: &str) -> Result<String, Box<dyn Error>> {
    token_of(claims.as_bytes())
}

/// As [`token_with`], for a payload that may not even be UTF-8.
pub(super) fn token_of(payload: &[u8]) -> Result<String, Box<dyn Error>> {
    Ok(Jws::signer().compact().payload(payload).sign(&key()?)?)
}

/// What reading the JWT of `claims` refuses in its claims set, if anything. Refused as a token
/// instead, the claims never got their turn: the test is wrong, and says so.
pub(super) fn refused(claims: &str) -> Result<Option<ClaimsReadErrors>, Box<dyn Error>> {
    refused_bytes(claims.as_bytes())
}

/// As [`refused`], for a payload that may not even be UTF-8.
pub(super) fn refused_bytes(payload: &[u8]) -> Result<Option<ClaimsReadErrors>, Box<dyn Error>> {
    match Jwt::verifier(&token_of(payload)?) {
        Err(JwtReadErrors::Claims(error)) => Ok(Some(error)),

        Err(error) => Err(format!("refused as a token, not by its claims: {error}").into()),

        Ok(_) => Ok(None),
    }
}
