//! Control client and offline readers. No worker connection or live policy.
mod cli;
mod offline;
pub mod status;
pub use cli::run;
