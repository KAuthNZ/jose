use crate::jws::constants::MAX_TOKEN_LEN;

use super::compact_errors::CompactErrors;

/// A compact JWS cut at its dots (RFC 7515 §7.1), nothing decoded: each mode reads the segments
/// it carries, in its own order.
pub(crate) struct CompactSegments<'t> {
    pub(crate) header: &'t str,

    /// Empty when the payload travels apart (RFC 7515 Appendix F).
    pub(crate) payload: &'t str,

    pub(crate) signature: &'t str,

    /// `header.payload` as it came: what is verified when the payload is inside (RFC 7515 §5.2),
    /// never encoded again.
    pub(crate) signing_input: &'t str,
}

impl<'t> CompactSegments<'t> {
    pub(crate) fn cut(token: &'t str) -> Result<Self, CompactErrors> {
        if token.len() > MAX_TOKEN_LEN {
            return Err(CompactErrors::TokenTooLarge);
        }

        // Cut at the last dot, then at the first: nothing is indexed by position.
        let (signing_input, signature) = token.rsplit_once('.').ok_or(CompactErrors::NotCompact)?;

        let (header, payload) = signing_input
            .split_once('.')
            .ok_or(CompactErrors::NotCompact)?;

        if payload.contains('.') {
            return Err(CompactErrors::NotCompact);
        }

        Ok(Self {
            header,
            payload,
            signature,
            signing_input,
        })
    }
}
