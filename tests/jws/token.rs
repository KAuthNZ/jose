use std::error::Error;

use super::support::Rng;

use super::support::Mode;

use super::support::es256;

use super::support::hs256;

use super::support::rs256;

use super::support::ed25519;

use super::support::ALPHABET;

use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::jwa::Hs256;

use kauthnz_jose::jwa::Rs256;

use kauthnz_jose::jws::Signer;

use kauthnz_jose::jws::Verifier;

use super::support::rfc_7515_a_2;

use super::support::RFC_7515_A_1_SECRET;

use kauthnz_jose::jwa::SigningAlgorithm;

/// One change to `token`: a byte replaced, inserted or removed, the token cut, two segments
/// swapped, or a piece of it repeated at its end.
fn mutate(token: &str, rng: &mut Rng) -> Result<String, Box<dyn Error>> {
    let mut bytes = token.as_bytes().to_vec();

    match rng.below(6) {
        0 => {
            let at = rng.below(bytes.len());

            *bytes.get_mut(at).ok_or("a byte of the token")? = rng.next() as u8;
        }

        1 => {
            let at = rng.below(bytes.len() + 1);

            bytes.insert(at, rng.next() as u8);
        }

        2 => {
            let at = rng.below(bytes.len());

            bytes.remove(at);
        }

        3 => {
            let to = rng.below(bytes.len());

            bytes.truncate(to);
        }

        4 => {
            let mut segments: Vec<&str> = token.split('.').collect();

            let one = rng.below(segments.len());

            let other = (one + 1 + rng.below(segments.len() - 1)) % segments.len();

            segments.swap(one, other);

            bytes = segments.join(".").into_bytes();
        }

        _ => {
            let from = rng.below(bytes.len());

            let to = from + rng.below(bytes.len() - from);

            let piece = bytes.get(from..to).ok_or("a piece of the token")?.to_vec();

            bytes.extend_from_slice(&piece);
        }
    }

    // What a caller holds is a `&str`: what is not UTF-8 is made valid first.
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// `rounds` changes to the token of each mode, each checked in the mode it was signed in: there
/// the original verifies.
fn refuses_mutations<S, V>(
    signer: &S,
    verifier: &V,
    rounds: usize,
    rng: &mut Rng,
) -> Result<(), Box<dyn Error>>
where
    S: Signer,
    V: Verifier,
{
    for mode in Mode::ALL {
        let original = mode.sign(signer)?;

        assert!(mode.verifies(&original, verifier), "{mode:?}");

        for round in 0..rounds {
            let mutated = mutate(&original, rng)?;

            if mutated != original {
                assert!(
                    !mode.verifies(&mutated, verifier),
                    "{mode:?} round {round}: {mutated:?}"
                );
            }
        }
    }

    Ok(())
}

/// Every character of the token of each mode, replaced by every other one of base64url. Each
/// segment decodes only from its one canonical spelling and the signature covers the rest, so no
/// second token verifies: not even a last character that differs only in the bits it does not
/// use. HS256 only: the spelling of a segment is no algorithm's own.
#[test]
fn no_character_of_the_token_can_be_changed_and_still_verify() -> Result<(), Box<dyn Error>> {
    let key = hs256()?;

    for mode in Mode::ALL {
        let token = mode.sign(&key)?;

        for (at, original) in token.char_indices().filter(|&(_, c)| c != '.') {
            for replacement in ALPHABET.chars().filter(|&c| c != original) {
                let mut changed = token.clone();

                changed.replace_range(at..=at, replacement.encode_utf8(&mut [0; 4]));

                assert!(
                    !mode.verifies(&changed, &key),
                    "{mode:?} {at}: {original} -> {replacement}"
                );
            }
        }
    }

    Ok(())
}

/// Bytes replaced, inserted, removed, cut, swapped and repeated, in the tokens of the four
/// families and the three modes, signed and verified by the key or by the JWK it came in, bound by
/// its type or at run time: refused every time, never a panic.
#[test]
fn a_mutated_token_is_refused_and_never_panics() -> Result<(), Box<dyn Error>> {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);

    let hs256 = hs256()?;

    refuses_mutations(&hs256, &hs256, 10_000, &mut rng)?;

    let es256 = es256()?;

    refuses_mutations(&es256, &es256.public(), 1_000, &mut rng)?;

    let ed25519 = ed25519()?;

    refuses_mutations(&ed25519, &ed25519.public(), 1_000, &mut rng)?;

    let rs256 = rs256()?;

    refuses_mutations(&rs256, &rs256.public(), 1_000, &mut rng)?;

    let secret = format!(r#"{{"kty":"oct","k":"{RFC_7515_A_1_SECRET}"}}"#);

    let hs256_jwk = Jwk::read_secret(secret.as_bytes())?.bind::<Hs256>()?;

    refuses_mutations(&hs256_jwk, &hs256_jwk, 1_000, &mut rng)?;

    let rs256_jwk = rfc_7515_a_2()?.bind::<Rs256>()?;

    refuses_mutations(&rs256_jwk, &rs256_jwk.public(), 1_000, &mut rng)?;

    let hs256_bound =
        Jwk::read_secret(secret.as_bytes())?.bind_expected(SigningAlgorithm::Hs256)?;

    refuses_mutations(&hs256_bound, &hs256_bound, 1_000, &mut rng)?;

    let rs256_bound = rfc_7515_a_2()?.bind_expected(SigningAlgorithm::Rs256)?;

    refuses_mutations(&rs256_bound, &rs256_bound.public(), 1_000, &mut rng)
}

/// Any bytes at all, and three segments of base64url that get past the shape: refused in every
/// mode, never a panic.
#[test]
fn random_strings_are_refused_and_never_panic() -> Result<(), Box<dyn Error>> {
    let key = hs256()?;

    let mut rng = Rng(0x1234_5678_9abc_def1);

    for round in 0..20_000 {
        let token = if round % 2 == 0 {
            let bytes: Vec<u8> = (0..rng.below(300)).map(|_| rng.next() as u8).collect();

            String::from_utf8_lossy(&bytes).into_owned()
        } else {
            let mut segment = || -> String {
                (0..rng.below(100))
                    .map(|_| char::from(ALPHABET.as_bytes()[rng.below(ALPHABET.len())]))
                    .collect()
            };

            format!("{}.{}.{}", segment(), segment(), segment())
        };

        for mode in Mode::ALL {
            assert!(
                !mode.verifies(&token, &key),
                "{mode:?} round {round}: {token:?}"
            );
        }
    }

    Ok(())
}
