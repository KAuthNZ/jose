mod errors;

mod oct_secret_key;

#[cfg(feature = "aws-lc-rs")]
mod aws_lc_hmac_keys;

#[cfg(test)]
mod tests;

pub use errors::OctKeyErrors;

pub(crate) use oct_secret_key::OctSecretKey;
