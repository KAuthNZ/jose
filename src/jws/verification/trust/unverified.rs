/// What came in a token whose signature is not proven yet: read it to choose the key and whether to
/// verify, never to act on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unverified {}
