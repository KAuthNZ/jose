/// Nesting levels the value of an extra claim can have. The claims set is one object, and the JSON
/// parser this crate reads it with takes 127 levels in all: a deeper claim would make a token the
/// crate itself can't read back.
pub(super) const MAX_CLAIM_DEPTH: usize = 126;
