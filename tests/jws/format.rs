//! RFC 8725bis §2.13 and §3.14: a token here is only the Compact Serialization, segments of
//! base64url joined by dots. A JWS in the JSON Serialization, or a token with any other character,
//! is not one: refused by the reader of every mode.

use std::error::Error;

use super::support::Mode;

use super::support::hs256;

use kauthnz_jose::jws::CompactErrors;

/// The flattened and the general JSON Serialization of RFC 7515 §7.2, made of the very segments of
/// a token of each mode that verifies.
#[test]
fn the_json_serialization_is_not_read_as_the_compact_one() -> Result<(), Box<dyn Error>> {
    let key = hs256()?;

    for mode in Mode::ALL {
        let token = mode.sign(&key)?;

        let mut segments = token.split('.');

        let header = segments.next().ok_or("a header")?;

        let payload = segments.next().ok_or("a payload")?;

        let signature = segments.next().ok_or("a signature")?;

        for json in [
            format!(
                r#"{{"protected":"{header}","payload":"{payload}","signature":"{signature}"}}"#
            ),
            format!(
                r#"{{"payload":"{payload}","signatures":[{{"protected":"{header}","signature":"{signature}"}}]}}"#
            ),
        ] {
            assert_eq!(
                mode.read_error(&json),
                Some(CompactErrors::NotCompact),
                "{mode:?} {json}"
            );
        }
    }

    Ok(())
}

/// Every character a lenient reader might skip or decode, padding and the other alphabet of
/// base64 among them, put at every place of a token of each mode that verifies: none of them
/// verifies.
#[test]
fn a_character_outside_base64url_and_the_dot_refuses_the_token() -> Result<(), Box<dyn Error>> {
    let key = hs256()?;

    for mode in Mode::ALL {
        let token = mode.sign(&key)?;

        assert!(mode.verifies(&token, &key), "{mode:?}");

        for character in [
            '=', '+', '/', ' ', '\t', '\n', '\r', '{', '}', '"', '\'', '%', '\\', ',', ':', '\0',
        ] {
            for at in 0..=token.len() {
                let mut changed = token.clone();

                changed.insert(at, character);

                assert!(
                    !mode.verifies(&changed, &key),
                    "{mode:?} {character:?} at {at}"
                );
            }
        }
    }

    Ok(())
}
