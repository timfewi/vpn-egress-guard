//! All instants are elapsed milliseconds in one boot, not civil time.
use crate::files;
use rustix::time::{ClockId, clock_gettime};
use serde::Deserialize;
use std::path::Path;

pub const WINDOW: u64 = 10_000;
pub const WRITE_BUDGET: u64 = 2_000;
pub const INTERVAL: u64 = 3_000;
const LIMIT: u64 = 4096;

pub fn boottime() -> u64 {
    let t = clock_gettime(ClockId::Boottime);
    // Floor the oldest observation. Keep a separate margin for timer units
    // and sub-millisecond skew in the kernel adapter.
    (t.tv_sec as u64)
        .saturating_mul(1000)
        .saturating_add(t.tv_nsec as u64 / 1_000_000)
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub ipv4: bool,
    pub ipv6: bool,
    pub dns: bool,
    pub reachable: bool,
    pub identity: bool,
    pub routes: bool,
    pub generation: u64,
    pub observed_generation: u64,
    pub age_ms: u64,
}

impl Evidence {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() as u64 > LIMIT
            || bytes.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{')
        {
            return Err("expected a bounded evidence object");
        }
        serde_json::from_slice(bytes).map_err(|_| "invalid evidence")
    }

    /// Not an authorization. The live path must also check its epoch,
    /// snapshot, attempt, active policy, remaining lease and acknowledgement.
    pub fn agrees(&self) -> bool {
        self.ipv4
            && self.ipv6
            && self.dns
            && self.reachable
            && self.identity
            && self.routes
            && self.generation == self.observed_generation
            && self.age_ms < WINDOW
    }
}

pub fn explain(path: &Path) -> Result<bool, &'static str> {
    let bytes = files::offline(path, LIMIT).map_err(files::FileError::message)?;
    Ok(Evidence::parse(&bytes)?.agrees())
}

pub fn allowance(duration_ms: u64, queue_ms: u64, budget_ms: u64) -> u64 {
    WINDOW
        .checked_sub(duration_ms)
        .and_then(|n| n.checked_sub(queue_ms))
        .and_then(|n| n.checked_sub(budget_ms))
        .unwrap_or(0)
}

pub fn deadline(start: u64) -> Option<u64> {
    start.checked_add(WINDOW)
}

/// Recompute at every hop, including after acquiring the writer. Never let
/// the receiving clock resurrect time spent in the controller's queue.
pub fn remaining(start: u64, now: u64) -> u64 {
    if deadline(start).is_none() {
        return 0;
    }
    now.checked_sub(start)
        .map_or(0, |age| allowance(age, 0, WRITE_BUDGET))
}

/// Readback is a relative timeout, sampled *between* submit and reply.
/// The earliest expiration bounds status. The latest possible expiration
/// (including kernel rounding) must still satisfy the original deadline.
pub fn acknowledged(
    start: u64,
    submitted: u64,
    now: u64,
    ttl: u64,
    readback: u64,
    rounding: u64,
) -> Option<u64> {
    let allowed = remaining(start, submitted);
    let earliest = submitted.checked_add(readback)?.checked_sub(rounding)?;
    let latest = now.checked_add(readback)?.checked_add(rounding)?;
    (now.checked_sub(submitted)? < WRITE_BUDGET
        && ttl != 0
        && ttl <= allowed
        && readback <= ttl.checked_add(rounding)?
        && earliest > now
        && latest <= deadline(start)?)
    .then_some(earliest)
}
