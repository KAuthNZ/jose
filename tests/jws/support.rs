use super::base64url;

use std::error::Error;

use serde_json::Value;

use kauthnz_jose::jwk::Jwk;

use kauthnz_jose::jws::Jws;

use kauthnz_jose::key::Key;

use kauthnz_jose::jwa::Es256;

use kauthnz_jose::jwa::Hs256;

use kauthnz_jose::jwa::Rs256;

use kauthnz_jose::jws::Signer;

use kauthnz_jose::key::Secret;

use kauthnz_jose::jwa::Ed25519;

use kauthnz_jose::key::Private;

use kauthnz_jose::jws::Verifier;

use kauthnz_jose::jws::CompactErrors;

use kauthnz_jose::jws::VerificationErrors;

/// What every token here signs: the `$.02` of RFC 7797 §4, whose `.` only a detached payload can
/// hold unencoded.
pub(super) const PAYLOAD: &[u8] = b"$.02";

/// The alphabet of base64url (RFC 4648 §5).
pub(super) const ALPHABET: &str =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The secret of RFC 7515 A.1: 64 bytes, enough for HS512 too.
pub(super) const RFC_7515_A_1_SECRET: &str =
    "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";

/// The seed of the Ed25519 key of RFC 8037 A.1.
pub(super) const RFC_8037_A_1_SEED: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";

/// The public half of the P-256 key of RFC 7515 A.3.1 and of the Ed25519 key of RFC 8037 A.1:
/// what anyone has.
pub(super) const ES256_X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";

pub(super) const ES256_Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";

pub(super) const ED25519_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

/// The private half of the P-256 key of RFC 7515 A.3.1.
const ES256_D: &str = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI";

const RSA_RFC_KEYS: &str = include_str!("../../testdata/rsa/rfc_private_keys.json");

/// The secret of RFC 7515 A.1, under HS256.
pub(super) fn hs256() -> Result<Key<Secret<Hs256>>, Box<dyn Error>> {
    Ok(Key::from_bytes(&base64url::decode(RFC_7515_A_1_SECRET)?)?)
}

/// The P-256 key of RFC 7515 A.3.1, read from its private JWK.
pub(super) fn es256() -> Result<Key<Private<Es256>>, Box<dyn Error>> {
    let jwk =
        format!(r#"{{"kty":"EC","crv":"P-256","x":"{ES256_X}","y":"{ES256_Y}","d":"{ES256_D}"}}"#);

    Ok(Jwk::read_private(jwk.as_bytes())?
        .bind::<Es256>()?
        .key()
        .duplicate())
}

/// The Ed25519 key of RFC 8037 A.1, read from its private JWK.
pub(super) fn ed25519() -> Result<Key<Private<Ed25519>>, Box<dyn Error>> {
    let jwk =
        format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{ED25519_X}","d":"{RFC_8037_A_1_SEED}"}}"#);

    Ok(Jwk::read_private(jwk.as_bytes())?
        .bind::<Ed25519>()?
        .key()
        .duplicate())
}

/// A member of the RSA key of RFC 7515 A.2, in base64url as the RFC prints it.
pub(super) fn rfc_7515_a_2_member(name: &str) -> Result<String, Box<dyn Error>> {
    let keys: Vec<Value> = serde_json::from_str(RSA_RFC_KEYS)?;

    let key = keys
        .iter()
        .find(|key| key.get("source").and_then(Value::as_str) == Some("RFC 7515 A.2"))
        .ok_or("no key of RFC 7515 A.2")?;

    Ok(key
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("no member {name}"))?
        .to_owned())
}

/// The private JWK of the key of RFC 7515 A.2: 2048 bits, for any alg of RSA.
pub(super) fn rfc_7515_a_2() -> Result<Jwk<Private>, Box<dyn Error>> {
    let mut members = Vec::new();

    for name in ["n", "e", "d", "p", "q", "dp", "dq", "qi"] {
        members.push(format!(r#""{name}":"{}""#, rfc_7515_a_2_member(name)?));
    }

    let jwk = format!(r#"{{"kty":"RSA",{}}}"#, members.join(","));

    Ok(Jwk::read_private(jwk.as_bytes())?)
}

pub(super) fn rs256() -> Result<Key<Private<Rs256>>, Box<dyn Error>> {
    Ok(rfc_7515_a_2()?.bind::<Rs256>()?.key().duplicate())
}

/// The bytes of `hex`, as the RFCs and the papers print them.
pub(super) fn unhex(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if !hex.len().is_multiple_of(2) {
        return Err(format!("odd hex {hex}").into());
    }

    hex.as_bytes()
        .chunks(2)
        .map(|pair| Ok(u8::from_str_radix(str::from_utf8(pair)?, 16)?))
        .collect()
}

/// A compact JWS of `header` exactly as given, malformed or not even UTF-8 if so, signed by `key`
/// whatever `alg` it says: what an attacker sends.
pub(super) fn forge<S>(header: &[u8], payload: &[u8], key: &S) -> Result<String, Box<dyn Error>>
where
    S: Signer,
{
    let input = format!(
        "{}.{}",
        base64url::encode(header),
        base64url::encode(payload)
    );

    let signature = key.sign(input.as_bytes())?;

    Ok(format!("{input}.{}", base64url::encode(&signature)))
}

/// The three compact modes: how each signs [`PAYLOAD`] and verifies it.
#[derive(Debug, Clone, Copy)]
pub(super) enum Mode {
    Compact,

    CompactDetached,

    UnencodedDetached,
}

impl Mode {
    pub(super) const ALL: [Self; 3] = [
        Self::Compact,
        Self::CompactDetached,
        Self::UnencodedDetached,
    ];

    pub(super) fn sign<S>(self, key: &S) -> Result<String, Box<dyn Error>>
    where
        S: Signer,
    {
        let signer = Jws::signer();

        Ok(match self {
            Self::Compact => signer.compact().payload(PAYLOAD).sign(key),

            Self::CompactDetached => signer.compact_detached().payload(PAYLOAD).sign(key),

            Self::UnencodedDetached => signer.unencoded_detached().payload(PAYLOAD).sign(key),
        }?)
    }

    /// The header of a token of this mode that says `alg`: with `b64` false, listed in `crit`, in
    /// the mode whose payload is not encoded (RFC 7797 §3, §6).
    pub(super) fn header(self, alg: &str) -> String {
        match self {
            Self::Compact | Self::CompactDetached => format!(r#"{{"alg":"{alg}"}}"#),

            Self::UnencodedDetached => {
                format!(r#"{{"alg":"{alg}","b64":false,"crit":["b64"]}}"#)
            }
        }
    }

    /// A token of this mode whose header says `alg`, its signature what `sign` makes of the signing
    /// input of [`PAYLOAD`]: what an attacker forges, with any key or secret of theirs.
    pub(super) fn forged<F>(self, alg: &str, sign: F) -> Result<String, Box<dyn Error>>
    where
        F: FnOnce(&[u8]) -> Result<Vec<u8>, Box<dyn Error>>,
    {
        let header = base64url::encode(self.header(alg).as_bytes());

        let payload = base64url::encode(PAYLOAD);

        // RFC 7515 §5.1, and RFC 7797 §3 for the payload not encoded.
        let input = match self {
            Self::Compact | Self::CompactDetached => format!("{header}.{payload}").into_bytes(),

            Self::UnencodedDetached => [header.as_bytes(), b".", PAYLOAD].concat(),
        };

        let signature = base64url::encode(&sign(&input)?);

        Ok(match self {
            Self::Compact => format!("{header}.{payload}.{signature}"),

            Self::CompactDetached | Self::UnencodedDetached => format!("{header}..{signature}"),
        })
    }

    /// Read in this mode, [`PAYLOAD`] given apart in the modes that take it apart, then verified
    /// with `key`: why it is refused, if it is.
    pub(super) fn refusal<V>(
        self,
        token: &str,
        key: &V,
    ) -> Result<Option<VerificationErrors>, Box<dyn Error>>
    where
        V: Verifier,
    {
        let verifier = Jws::verifier(token);

        Ok(match self {
            Self::Compact => verifier.compact()?.verify(key).err(),

            Self::CompactDetached => verifier
                .compact_detached()?
                .payload(PAYLOAD)
                .verify(key)
                .err(),

            Self::UnencodedDetached => verifier
                .unencoded_detached()?
                .payload(PAYLOAD)
                .verify(key)
                .err(),
        })
    }

    /// What the reader of this mode refuses, before any key.
    pub(super) fn read_error(self, token: &str) -> Option<CompactErrors> {
        let verifier = Jws::verifier(token);

        match self {
            Self::Compact => verifier.compact().err(),

            Self::CompactDetached => verifier.compact_detached().err(),

            Self::UnencodedDetached => verifier.unencoded_detached().err(),
        }
    }

    /// [`PAYLOAD`] given apart in the modes that take it apart.
    pub(super) fn verifies<V>(self, token: &str, key: &V) -> bool
    where
        V: Verifier,
    {
        let verifier = Jws::verifier(token);

        match self {
            Self::Compact => verifier.compact().is_ok_and(|jws| jws.verify(key).is_ok()),

            Self::CompactDetached => verifier
                .compact_detached()
                .is_ok_and(|jws| jws.payload(PAYLOAD).verify(key).is_ok()),

            Self::UnencodedDetached => verifier
                .unencoded_detached()
                .is_ok_and(|jws| jws.payload(PAYLOAD).verify(key).is_ok()),
        }
    }
}

/// xorshift64: the same sequence every run, so a failure can be repeated.
pub(super) struct Rng(pub(super) u64);

impl Rng {
    pub(super) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;

        self.0 ^= self.0 >> 7;

        self.0 ^= self.0 << 17;

        self.0
    }

    /// Below `n`, which is never 0.
    pub(super) fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}
