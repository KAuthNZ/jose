/// The value of one member of an object written by [`write_wiped_members`]: a string or an array
/// of strings, escaped as JSON strings, or a string written as it is.
///
/// Without `Debug` on purpose: a `Plain` one may be a secret.
///
/// [`write_wiped_members`]: super::write_wiped_members
pub(crate) enum WipedMember<'a> {
    Text(&'a str),

    /// Between quotes as it is, never escaped, so never copied: only `A-Z a-z 0-9 - _`, the bytes
    /// of base64url and of the registered names.
    Plain(&'a str),

    List(Vec<&'a str>),
}
