//! The service module alone constructs the live kernel adapter under a fence.
pub mod nft;
pub mod render;
mod service;
pub mod worker;
pub use service::{guard, worker};
