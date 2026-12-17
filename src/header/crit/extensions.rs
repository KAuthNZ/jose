/// The extensions of yours a received `crit` may list (RFC 7515 §4.1.11), carried by a marker
/// type like [`TokenType`](crate::header::typ::TokenType). To understand an extension is to have
/// the code that processes it, so its names are known when building, never read from
/// configuration.
///
/// The names are the ones signing lets you mark critical: at least one, since an empty `crit` is
/// refused (RFC 7515 §4.1.11); none empty, none repeated, visible ASCII only; and none reserved,
/// `b64` among them, which this crate understands by itself.
///
/// ```ignore
/// struct Policies;
///
/// impl Extensions for Policies {
///     const NAMES: &'static [&'static str] = &["policy"];
/// }
/// ```
pub trait Extensions {
    const NAMES: &'static [&'static str];
}
