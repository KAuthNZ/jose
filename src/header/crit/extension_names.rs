use crate::header::visible_ascii::is_visible_ascii;

use crate::header::constants::RESERVED_HEADER_PARAMS;

/// The names of an `Extensions`, checked when building: the ones signing lets you mark critical.
/// Each rule fails with its own message.
pub(crate) const fn assert_extension_names(names: &[&str]) {
    assert!(
        !names.is_empty(),
        "Extensions::NAMES is empty: an empty `crit` is refused (RFC 7515 §4.1.11)"
    );

    assert!(no_empty_name(names), "Extensions::NAMES has an empty name");

    assert!(
        only_visible_ascii(names),
        "Extensions::NAMES has a name with a character other than visible ASCII"
    );

    assert!(
        no_reserved_name(names),
        "Extensions::NAMES has a reserved name: registered for JWS, JWE or JWA, or `b64`"
    );

    assert!(
        no_repeated_name(names),
        "Extensions::NAMES has a name twice"
    );
}

/// As `ExtraParamErrors::EmptyName` when signing.
const fn no_empty_name(names: &[&str]) -> bool {
    let mut rest = names;

    while let [name, tail @ ..] = rest {
        if name.is_empty() {
            return false;
        }

        rest = tail;
    }

    true
}

/// As `ExtraParamErrors::CharNotAllowedInName` when signing.
const fn only_visible_ascii(names: &[&str]) -> bool {
    let mut rest = names;

    while let [name, tail @ ..] = rest {
        if !is_visible_ascii(name) {
            return false;
        }

        rest = tail;
    }

    true
}

/// As `ExtraParamErrors::Reserved` when signing.
const fn no_reserved_name(names: &[&str]) -> bool {
    let mut rest = names;

    while let [name, tail @ ..] = rest {
        if contains(&RESERVED_HEADER_PARAMS, name) {
            return false;
        }

        rest = tail;
    }

    true
}

/// As `ExtraParamErrors::Duplicate` when signing.
const fn no_repeated_name(names: &[&str]) -> bool {
    let mut rest = names;

    while let [name, tail @ ..] = rest {
        if contains(tail, name) {
            return false;
        }

        rest = tail;
    }

    true
}

const fn contains(names: &[&str], name: &str) -> bool {
    let mut rest = names;

    while let [candidate, tail @ ..] = rest {
        if same(candidate.as_bytes(), name.as_bytes()) {
            return true;
        }

        rest = tail;
    }

    false
}

/// `==` on `str` is not `const`.
const fn same(mut a: &[u8], mut b: &[u8]) -> bool {
    loop {
        match (a, b) {
            ([], []) => return true,

            ([x, a_tail @ ..], [y, b_tail @ ..]) if *x == *y => {
                a = a_tail;
                b = b_tail;
            }

            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::jws::SigningErrors;

    use crate::header::ProtectedHeader;

    use super::*;

    fn understandable(name: &'static str) -> bool {
        let names = [name];

        no_empty_name(&names) && only_visible_ascii(&names) && no_reserved_name(&names)
    }

    /// What `critical_param` leaves in the header.
    fn markable_critical(name: &'static str) -> bool {
        let header = ProtectedHeader {
            crit: vec![name],

            extra: vec![(name, "value".to_owned())],

            ..ProtectedHeader::default()
        };

        header.validate::<SigningErrors>().is_ok()
    }

    #[test]
    fn a_name_can_be_understood_exactly_when_signing_can_mark_it_critical() {
        let names = [
            "policy",
            "https://kauthnz.example/policy",
            "ALG",
            "al",
            "algo",
            "",
            "a b",
            "\u{202e}pxe",
            "caf\u{e9}",
        ];

        for name in names.into_iter().chain(RESERVED_HEADER_PARAMS) {
            assert_eq!(understandable(name), markable_critical(name), "{name:?}");
        }
    }

    #[test]
    fn a_repeated_name_is_one_written_whole_twice_not_a_prefix_of_another() {
        assert!(!no_repeated_name(&["policy", "tenant", "policy"]));

        assert!(no_repeated_name(&["policy", "polic", "policy2"]));
    }
}
