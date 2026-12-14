use aws_lc_rs::hmac::Key;

use aws_lc_rs::hmac::HMAC_SHA256;

use aws_lc_rs::hmac::HMAC_SHA384;

use aws_lc_rs::hmac::HMAC_SHA512;

/// The secret keyed into HMAC once for each hash, as aws-lc keeps it: the secret already mixed
/// into the hash is what each MAC starts from, instead of mixing it in again. That state is the
/// secret's equal, and aws-lc wipes it on drop.
#[derive(Clone)]
pub(crate) struct HmacKeys {
    pub(crate) hs256: Key,

    pub(crate) hs384: Key,

    pub(crate) hs512: Key,
}

impl HmacKeys {
    /// aws-lc-rs panics only when aws-lc can't allocate the state, as Rust aborts on any
    /// allocation that fails.
    pub(super) fn new(k: &[u8]) -> Self {
        Self {
            hs256: Key::new(HMAC_SHA256, k),
            hs384: Key::new(HMAC_SHA384, k),
            hs512: Key::new(HMAC_SHA512, k),
        }
    }
}
