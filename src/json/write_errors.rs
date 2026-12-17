#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JsonWriteErrors {
    /// The length of the object doesn't fit in `usize`.
    TooLong,

    /// A `Plain` value with a byte outside `A-Z a-z 0-9 - _`: unescaped, it could end its string.
    NotPlain,
}
