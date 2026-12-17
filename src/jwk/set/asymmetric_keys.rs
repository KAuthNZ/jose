use serde_json::Value;

use crate::jwa::KeyType;

use crate::jwk::raw::ScrubbedMembers;

use super::errors::JwkSetErrors;

/// No entry is of an asymmetric `kty`: a set of secrets holds symmetric keys only, and a public
/// or a private key in it says it is not the set that was meant.
///
/// Before any key is read and for the whole set: reading the key as a secret would refuse it and
/// leave it out, and the set would load as if it were not there. A `kty` this crate does not know
/// is not judged here: the key is left out when read (RFC 7517 §5).
pub(super) fn no_asymmetric_keys(entries: &[ScrubbedMembers]) -> Result<(), JwkSetErrors> {
    for (index, entry) in entries.iter().enumerate() {
        let kty = entry
            .get("kty")
            .and_then(Value::as_str)
            .and_then(KeyType::from_name);

        if kty.is_some_and(|kty| kty != KeyType::Oct) {
            return Err(JwkSetErrors::NotASecret { index });
        }
    }

    Ok(())
}
