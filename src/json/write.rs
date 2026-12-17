use std::collections::BTreeMap;

use serde_json::Value;

use super::member::Member;

use super::constants::OBJECT_CAPACITY;

/// A JSON object of string members, in the order of the map, without whitespace. Each name and
/// value is escaped as a JSON string here and nowhere else.
///
/// A `BTreeMap` so the order is the map's and not the caller's: `&str` orders by bytes, which in
/// UTF-8 is the order of the code points. Written by hand so nothing in between can reorder or
/// space it.
pub(crate) fn write_object<V>(members: &BTreeMap<&str, V>) -> String
where
    V: AsRef<str>,
{
    let mut json = String::with_capacity(OBJECT_CAPACITY);

    json.push('{');

    for (position, (name, value)) in members.iter().enumerate() {
        if position > 0 {
            json.push(',');
        }

        push_string(&mut json, name);

        json.push(':');

        push_string(&mut json, value.as_ref());
    }

    json.push('}');

    json
}

/// As [`write_object`], with members that may also be arrays of strings, each element escaped
/// as a JSON string, in the order given, without whitespace, booleans and numbers, written bare,
/// objects of strings, written by [`write_object`], or any JSON value, as serde_json writes it.
pub(crate) fn write_members(members: &BTreeMap<&str, Member<'_>>) -> String {
    let mut json = String::with_capacity(OBJECT_CAPACITY);

    json.push('{');

    for (position, (name, value)) in members.iter().enumerate() {
        if position > 0 {
            json.push(',');
        }

        push_string(&mut json, name);

        json.push(':');

        match value {
            Member::Bool(flag) => json.push_str(if *flag { "true" } else { "false" }),

            Member::Text(text) => push_string(&mut json, text),

            Member::List(items) => {
                json.push('[');

                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        json.push(',');
                    }

                    push_string(&mut json, item);
                }

                json.push(']');
            }

            Member::Object(members) => json.push_str(&write_object(members)),

            Member::Number(number) => json.push_str(&number.to_string()),

            Member::Json(value) => json.push_str(&value.to_string()),
        }
    }

    json.push('}');

    json
}

/// `text` as a JSON string (RFC 8259 §7). Without a quotation mark, a reverse solidus or a control
/// character, the only ones serde_json escapes, between quotes as it is: what serde_json would
/// write, without building a value and a text of its own for it. Through serde_json otherwise.
fn push_string(json: &mut String, text: &str) {
    if text
        .bytes()
        .any(|byte| byte < 0x20 || byte == b'"' || byte == b'\\')
    {
        json.push_str(&Value::from(text).to_string());
    } else {
        json.push('"');

        json.push_str(text);

        json.push('"');
    }
}
