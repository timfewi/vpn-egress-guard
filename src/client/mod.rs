//! Control client and offline readers. No worker connection or live policy.
mod cli;
mod live;
mod offline;
pub mod picker;
pub mod status;
pub mod view;
pub use cli::run;
