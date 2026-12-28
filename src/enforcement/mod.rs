//! The service module alone constructs the live kernel adapter under a fence.
mod nft;
pub mod readback;
pub mod render;
mod service;
pub mod worker;
pub use service::{guard, worker};
