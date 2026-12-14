use std::collections::BTreeMap;

use super::Member;

use super::WipedMember;

use super::write_object;

use super::write_members;

use super::JsonWriteErrors;

use super::write_wiped_members;

#[test]
fn the_members_are_written_in_the_order_of_their_names() {
    let members = BTreeMap::from([("y", "4"), ("kty", "EC"), ("crv", "P-256"), ("x", "3")]);

    assert_eq!(
        write_object(&members),
        r#"{"crv":"P-256","kty":"EC","x":"3","y":"4"}"#
    );
}

#[test]
fn a_name_and_a_value_are_written_as_json_strings() {
    let members = BTreeMap::from([(r#"n"a\me"#, r#"a"b\c"#.to_owned())]);

    assert_eq!(write_object(&members), r#"{"n\"a\\me":"a\"b\\c"}"#);
}

#[test]
fn a_control_character_is_escaped() {
    let members = BTreeMap::from([("k", "a\nb\u{0}")]);

    assert_eq!(write_object(&members), r#"{"k":"a\nb\u0000"}"#);
}

#[test]
fn a_string_is_written_byte_for_byte_as_serde_json_writes_it() {
    let chars = (0u8..=0x7f)
        .map(char::from)
        .chain(['\u{e9}', '\u{20ac}', '\u{2028}', '\u{1f600}']);

    for c in chars {
        let text = format!("a{c}b");

        let members = BTreeMap::from([("k", text.as_str())]);

        assert_eq!(
            write_object(&members),
            format!(r#"{{"k":{}}}"#, serde_json::Value::from(text.as_str())),
            "{c:?}"
        );
    }
}

#[test]
fn an_array_member_is_written_in_the_order_given_between_strings() {
    let members = BTreeMap::from([
        ("kty", Member::Text("EC")),
        ("key_ops", Member::List(vec!["verify", "sign"])),
        ("crv", Member::Text("P-256")),
    ]);

    assert_eq!(
        write_members(&members),
        r#"{"crv":"P-256","key_ops":["verify","sign"],"kty":"EC"}"#
    );
}

#[test]
fn each_element_of_an_array_member_is_escaped() {
    let members = BTreeMap::from([("k", Member::List(vec![r#"a"b"#, "c\nd"]))]);

    assert_eq!(write_members(&members), r#"{"k":["a\"b","c\nd"]}"#);
}

#[test]
fn a_wiped_object_without_plain_members_is_written_as_write_members_writes_it() {
    let members = BTreeMap::from([
        ("kid", Member::Text("a \"quoted\" kid\n")),
        ("key_ops", Member::List(vec!["sign", r#"a"b"#])),
        ("alg", Member::Text("ES256")),
    ]);

    let wiped = BTreeMap::from([
        ("kid", WipedMember::Text("a \"quoted\" kid\n")),
        ("key_ops", WipedMember::List(vec!["sign", r#"a"b"#])),
        ("alg", WipedMember::Text("ES256")),
    ]);

    assert_eq!(
        write_wiped_members(&wiped).unwrap().as_str(),
        write_members(&members)
    );
}

#[test]
fn a_plain_value_is_written_between_quotes_as_it_is() {
    let wiped = BTreeMap::from([
        (
            "d",
            WipedMember::Plain("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"),
        ),
        ("crv", WipedMember::Plain("P-256")),
    ]);

    assert_eq!(
        write_wiped_members(&wiped).unwrap().as_str(),
        r#"{"crv":"P-256","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#
    );
}

#[test]
fn a_plain_value_with_any_other_byte_is_refused() {
    for value in ["a\"b", "a b", r"a\b", "a\nb", "a/b", "a+b", "a=", "é"] {
        let wiped = BTreeMap::from([("d", WipedMember::Plain(value))]);

        assert_eq!(
            write_wiped_members(&wiped).err(),
            Some(JsonWriteErrors::NotPlain),
            "{value:?}"
        );
    }
}

#[test]
fn a_wiped_object_is_written_once_at_its_length() {
    let objects = [
        BTreeMap::new(),
        BTreeMap::from([("kty", WipedMember::Plain("OKP"))]),
        BTreeMap::from([
            (
                "d",
                WipedMember::Plain("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"),
            ),
            ("key_ops", WipedMember::List(vec!["sign", "verify"])),
            (
                "kid",
                WipedMember::Text("HMAC key used in JWS spec Example A.1"),
            ),
        ]),
    ];

    for members in &objects {
        let json = write_wiped_members(members).unwrap();

        assert_eq!(json.capacity(), json.len());
    }
}
