//! Read-only summary. A purpose-local tag is not authentication.
use crate::domain::machine::State;
use serde::{Deserialize, Serialize};
use std::hash::{DefaultHasher, Hash, Hasher};
use uuid::Uuid;
pub const EXPORT: &str = "/run/vpn-guard-status/status.json";
pub(crate) const TTL: u64 = 1500;
// A purpose-local freshness hint, not authentication or a stable identifier.
pub(crate) fn tag(id: Uuid) -> u64 {
    let mut hash = DefaultHasher::new();
    ("vpn-guard/research-status/v1", id).hash(&mut hash);
    hash.finish()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Export {
    pub(crate) version: u8,
    pub(crate) boot_tag: u64,
    pub(crate) issued_ms: u64,
    pub(crate) expires_ms: u64,
    pub(crate) state: State,
}

pub fn evaluate(state: State, same_boot: bool, remaining_ms: u64) -> State {
    if same_boot
        && (1..=TTL).contains(&remaining_ms)
        && matches!(state, State::Ready | State::Locked)
    {
        state
    } else {
        State::Unknown
    }
}
