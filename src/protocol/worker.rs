//! Typed private requests. No filter text, raw commands, URLs or evidence payloads.
use crate::domain::{
    identity::{Path, Stamp},
    machine::{Epoch, Ticket},
};
use serde::{Deserialize, Serialize};
pub const FAILED: &str = "enforcement uncertain";
pub(crate) const SOCKET: &str = "/run/vpn-guard-worker/control.sock";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Envelope<T> {
    pub(crate) version: u8,
    pub(crate) message: T,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub ticket: Ticket,
    pub profile: Stamp,
    pub path: Path,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "action", rename_all = "snake_case")]
pub enum Request {
    Close { epoch: Epoch },
    Prepare { proof: Proof },
    Submit { proof: Proof, ttl_ms: u64 },
    Inspect { epoch: Epoch },
}
#[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields, tag = "receipt", rename_all = "snake_case")]
pub enum Receipt {
    Closed { epoch: Epoch },
    Prepared { ticket: Ticket },
    Installed { ticket: Ticket, until: u64 },
    Status { epoch: Epoch, until: Option<u64> },
}
