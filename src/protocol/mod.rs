//! Disjoint public requests, observer reports and private worker messages.
pub mod control;
pub mod status;
pub(crate) mod strict;
pub mod worker;
pub use strict::unique_json;

/// A serde struct can also decode a positional sequence. Wire objects cannot.
pub(crate) fn object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, &'static str> {
    serde_json::from_slice::<strict::Object<T>>(bytes)
        .map(|o| o.0)
        .map_err(|_| "invalid object")
}
