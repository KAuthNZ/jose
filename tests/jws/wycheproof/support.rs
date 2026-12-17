use std::str;

use std::error::Error;

use serde_json::Value;

use base64ct::Encoding as _;

use base64ct::Base64UrlUnpadded;

use kauthnz_jose::jws::VerifierErrors;

/// The member `name` of `value`, as text.
pub(super) fn text<'v>(value: &'v Value, name: &str) -> Result<&'v str, Box<dyn Error>> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("no text {name}").into())
}

/// The member `name` of `value`, as a list.
pub(super) fn list<'v>(value: &'v Value, name: &str) -> Result<&'v [Value], Box<dyn Error>> {
    value
        .get(name)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| format!("no list {name}").into())
}

/// The member `name` of `value`, as a count.
pub(super) fn count(value: &Value, name: &str) -> Result<usize, Box<dyn Error>> {
    let number = value
        .get(name)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("no number {name}"))?;

    Ok(usize::try_from(number)?)
}

/// Whether `test` carries the flag `name`.
pub(super) fn flagged(test: &Value, name: &str) -> Result<bool, Box<dyn Error>> {
    Ok(list(test, "flags")?
        .iter()
        .any(|flag| flag.as_str() == Some(name)))
}

/// The bytes of `hex`, as Wycheproof writes them.
pub(super) fn unhex(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if !hex.len().is_multiple_of(2) {
        return Err(format!("odd hex {hex}").into());
    }

    hex.as_bytes()
        .chunks(2)
        .map(|pair| Ok(u8::from_str_radix(str::from_utf8(pair)?, 16)?))
        .collect()
}

pub(super) fn base64url(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

/// `tcId` and `comment` of `test`, to name it when it fails.
pub(super) fn case(test: &Value) -> Result<String, Box<dyn Error>> {
    Ok(format!(
        "tcId {}: {}",
        count(test, "tcId")?,
        text(test, "comment")?
    ))
}

/// What verifying `test` gives: a `valid` one verifies, and an `acceptable` one is refused as an
/// `invalid` one is, since a legacy form is still one more form of the same signature.
pub(super) fn expected(test: &Value) -> Result<Result<(), VerifierErrors>, Box<dyn Error>> {
    match text(test, "result")? {
        "valid" => Ok(Ok(())),

        "invalid" | "acceptable" => Ok(Err(VerifierErrors::InvalidSignature)),

        other => Err(format!("result {other}").into()),
    }
}
