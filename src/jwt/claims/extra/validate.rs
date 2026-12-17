use std::borrow::Cow;

use serde_json::Map;

use serde_json::Value;

use super::claim_name::ClaimName;

use crate::header::is_visible_ascii;

use super::errors::ExtraClaimErrors;

use super::constants::MAX_CLAIM_DEPTH;

use crate::jwt::claims::constants::REGISTERED_CLAIMS;

/// Every rule on one extra claim, on the value as it will be signed, against those already set. A
/// `null` inside a value is left alone: only a claim that is `null` has no value.
// The `Cow` is the point: a `&str` would lose whether the name was yours.
#[allow(clippy::ptr_arg)]
pub(crate) fn validate_extra_claim(
    name: &Cow<'static, str>,
    value: &Value,
    set: &Map<String, Value>,
) -> Result<(), ExtraClaimErrors> {
    let label = ClaimName::of(name);

    if name.is_empty() {
        return Err(ExtraClaimErrors::EmptyName);
    }

    if !is_visible_ascii(name) {
        return Err(ExtraClaimErrors::CharNotAllowedInName(label));
    }

    if REGISTERED_CLAIMS.contains(&name.as_ref()) {
        return Err(ExtraClaimErrors::Registered(label));
    }

    if set.contains_key(name.as_ref()) {
        return Err(ExtraClaimErrors::Duplicate(label));
    }

    if value.is_null() {
        return Err(ExtraClaimErrors::Null(label));
    }

    if nests_deeper_than(value, MAX_CLAIM_DEPTH) {
        return Err(ExtraClaimErrors::TooDeep(label));
    }

    Ok(())
}

/// Without recursion, so the check itself can't overflow the stack on the value it bounds.
fn nests_deeper_than(value: &Value, max: usize) -> bool {
    let mut pending = vec![(value, 0)];

    while let Some((value, depth)) = pending.pop() {
        let is_container = matches!(value, Value::Array(_) | Value::Object(_));

        if is_container && depth >= max {
            return true;
        }

        match value {
            Value::Array(items) => pending.extend(items.iter().map(|item| (item, depth + 1))),

            Value::Object(members) => {
                pending.extend(members.values().map(|member| (member, depth + 1)))
            }

            _ => {}
        }
    }

    false
}
