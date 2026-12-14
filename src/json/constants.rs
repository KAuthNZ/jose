/// The room an object written here starts with: a protected header or the claims of a token fit,
/// so it is written into one buffer, not moved each time it grows; a longer one grows from there.
pub(super) const OBJECT_CAPACITY: usize = 128;
