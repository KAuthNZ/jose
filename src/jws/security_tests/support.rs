use crate::jws::Jws;

use crate::key::Key;

use crate::base64url;

use crate::jwa::Es256;

use crate::jwa::Hs256;

use crate::jwa::Rs256;

use serde_json::Value;

use crate::jws::Signer;

use crate::key::Secret;

use crate::jwa::Ed25519;

use crate::key::Private;

use crate::jws::Verifier;

use elliptic_curve::SecretKey;

use crate::jws::CompactErrors;

use crate::jws::VerificationErrors;

use crate::key::material::RsaPrivateKey;

use crate::key::material::Ed25519PrivateKey;

use crate::key::material::EcCurvePrivateKey;

use crate::key::material::RsaPrivateComponents;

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

const RSA_RFC_KEYS: &str = include_str!("../../../testdata/rsa/rfc_private_keys.json");

pub(super) fn hs256() -> Key<Secret<Hs256>> {
    Key::from_bytes(&base64url::decode(RFC_7515_A_1_SECRET).unwrap()).unwrap()
}

/// The P-256 key of RFC 7515 A.3.1.
pub(super) fn es256() -> Key<Private<Es256>> {
    let d = base64url::decode("jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI").unwrap();

    Key::from_held(EcCurvePrivateKey::from_secret(SecretKey::from_slice(&d).unwrap()).unwrap())
}

/// The Ed25519 key of RFC 8037 A.1.
pub(super) fn ed25519() -> Key<Private<Ed25519>> {
    let seed: [u8; 32] = base64url::decode(RFC_8037_A_1_SEED)
        .unwrap()
        .try_into()
        .unwrap();

    Key::from_held(Ed25519PrivateKey::from_seed(&seed).unwrap())
}

/// A member of the RSA key of RFC 7515 A.2, in base64url as the RFC prints it.
pub(super) fn rfc_7515_a_2_member(name: &str) -> String {
    let Value::Array(keys) = serde_json::from_str(RSA_RFC_KEYS).unwrap() else {
        panic!("not an array");
    };

    let key = keys
        .iter()
        .find(|key| key.get("source").and_then(Value::as_str) == Some("RFC 7515 A.2"))
        .unwrap();

    key.get(name).and_then(Value::as_str).unwrap().to_owned()
}

/// The key of RFC 7515 A.2: 2048 bits, for any alg of RSA.
pub(super) fn rfc_7515_a_2() -> RsaPrivateKey {
    let [n, e, d, p, q, dp, dq, qi] = ["n", "e", "d", "p", "q", "dp", "dq", "qi"]
        .map(|name| base64url::decode(&rfc_7515_a_2_member(name)).unwrap());

    RsaPrivateKey::from_components(RsaPrivateComponents {
        n: &n,
        e: &e,
        d: &d,
        p: &p,
        q: &q,
        dp: &dp,
        dq: &dq,
        qi: &qi,
    })
    .unwrap()
}

pub(super) fn rs256() -> Key<Private<Rs256>> {
    Key::from_held(rfc_7515_a_2())
}

/// The bytes of `hex`, as the RFCs and the papers print them.
pub(super) fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// A compact JWS of `header` exactly as given, malformed or not even UTF-8 if so, signed by `key`
/// whatever `alg` it says: what an attacker sends.
pub(super) fn forge<S>(header: &[u8], payload: &[u8], key: &S) -> String
where
    S: Signer,
{
    let input = format!(
        "{}.{}",
        base64url::encode(header),
        base64url::encode(payload)
    );

    let signature = key.sign(input.as_bytes()).unwrap();

    format!("{input}.{}", base64url::encode(&signature))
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

    pub(super) fn sign<S>(self, key: &S) -> String
    where
        S: Signer,
    {
        let signer = Jws::signer();

        match self {
            Self::Compact => signer.compact().payload(PAYLOAD).sign(key),

            Self::CompactDetached => signer.compact_detached().payload(PAYLOAD).sign(key),

            Self::UnencodedDetached => signer.unencoded_detached().payload(PAYLOAD).sign(key),
        }
        .unwrap()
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
    pub(super) fn forged<F>(self, alg: &str, sign: F) -> String
    where
        F: FnOnce(&[u8]) -> Vec<u8>,
    {
        let header = base64url::encode(self.header(alg).as_bytes());

        let payload = base64url::encode(PAYLOAD);

        // RFC 7515 §5.1, and RFC 7797 §3 for the payload not encoded.
        let input = match self {
            Self::Compact | Self::CompactDetached => format!("{header}.{payload}").into_bytes(),

            Self::UnencodedDetached => [header.as_bytes(), b".", PAYLOAD].concat(),
        };

        let signature = base64url::encode(&sign(&input));

        match self {
            Self::Compact => format!("{header}.{payload}.{signature}"),

            Self::CompactDetached | Self::UnencodedDetached => format!("{header}..{signature}"),
        }
    }

    /// Read in this mode, [`PAYLOAD`] given apart in the modes that take it apart, then verified
    /// with `key`: why it is refused, if it is.
    pub(super) fn refusal<V>(self, token: &str, key: &V) -> Option<VerificationErrors>
    where
        V: Verifier,
    {
        let verifier = Jws::verifier(token);

        match self {
            Self::Compact => verifier.compact().unwrap().verify(key).err(),

            Self::CompactDetached => verifier
                .compact_detached()
                .unwrap()
                .payload(PAYLOAD)
                .verify(key)
                .err(),

            Self::UnencodedDetached => verifier
                .unencoded_detached()
                .unwrap()
                .payload(PAYLOAD)
                .verify(key)
                .err(),
        }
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
