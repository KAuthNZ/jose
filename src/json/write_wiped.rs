use serde_json::Value;

use zeroize::Zeroizing;

use std::collections::BTreeMap;

use super::wiped_member::WipedMember;

use super::write_errors::JsonWriteErrors;

/// As [`write_members`](super::write_members), into one buffer wiped on drop, made at the length
/// of the object: no buffer that grew is freed with a copy of a secret. Two passes over one
/// shape, so what is counted is what is written: the first adds up the lengths, the second
/// writes.
pub(crate) fn write_wiped_members(
    members: &BTreeMap<&str, WipedMember<'_>>,
) -> Result<Zeroizing<String>, JsonWriteErrors> {
    let mut len = 0usize;

    pieces(members, &mut |piece| {
        len = len
            .checked_add(piece.len())
            .ok_or(JsonWriteErrors::TooLong)?;

        Ok(())
    })?;

    let mut json = Zeroizing::new(String::with_capacity(len));

    pieces(members, &mut |piece| {
        json.push_str(piece);

        Ok(())
    })?;

    Ok(json)
}

/// The object in the pieces it is written in, the same for both passes.
fn pieces<F>(members: &BTreeMap<&str, WipedMember<'_>>, emit: &mut F) -> Result<(), JsonWriteErrors>
where
    F: FnMut(&str) -> Result<(), JsonWriteErrors>,
{
    emit("{")?;

    for (position, (name, value)) in members.iter().enumerate() {
        if position > 0 {
            emit(",")?;
        }

        emit(&Value::from(*name).to_string())?;

        emit(":")?;

        match value {
            WipedMember::Text(text) => emit(&Value::from(*text).to_string())?,

            WipedMember::List(items) => {
                emit("[")?;

                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        emit(",")?;
                    }

                    emit(&Value::from(*item).to_string())?;
                }

                emit("]")?;
            }

            WipedMember::Plain(plain) => {
                let is_plain = plain
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));

                if !is_plain {
                    return Err(JsonWriteErrors::NotPlain);
                }

                emit("\"")?;

                emit(plain)?;

                emit("\"")?;
            }
        }
    }

    emit("}")
}
