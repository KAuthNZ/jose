mod errors;

mod validate;

mod constants;

mod claim_name;

#[cfg(test)]
mod tests;

pub use claim_name::ClaimName;

pub use errors::ExtraClaimErrors;

pub(crate) use validate::validate_extra_claim;
