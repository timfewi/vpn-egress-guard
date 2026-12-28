//! Expired, future, foreign or untrusted summaries are not usable observations.
use crate::{
    domain::machine::State,
    platform::status::export,
    protocol::status::{TTL, evaluate, tag},
};
use std::path::Path;
use uuid::Uuid;
pub fn read(path: &Path, boot: Uuid, now: u64, owner: u32) -> State {
    let Some(record) = export(path, owner) else {
        return State::Unknown;
    };
    if record.version != 1
        || record.issued_ms > now
        || record.expires_ms.saturating_sub(record.issued_ms) > TTL
    {
        return State::Unknown;
    }
    evaluate(
        record.state,
        !boot.is_nil() && record.boot_tag == tag(boot),
        record.expires_ms.saturating_sub(now),
    )
}
