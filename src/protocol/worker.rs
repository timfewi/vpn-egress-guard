//! Typed private requests. No filter text, raw commands, URLs or evidence payloads.
use crate::domain::{
    identity::{Path, Stamp},
    lease,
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

impl Receipt {
    /// Recheck on receipt: the worker's observations can expire while a
    /// matching response is queued. This never authorizes a grant by itself.
    pub fn current_for(&self, request: Request, now: u64) -> bool {
        match (request, self) {
            (Request::Close { epoch }, Self::Closed { epoch: actual }) => epoch == *actual,
            (
                Request::Inspect { epoch },
                Self::Status {
                    epoch: actual,
                    until,
                },
            ) => epoch == *actual && until.is_none_or(|end| now < end),
            (Request::Prepare { proof }, Self::Prepared { ticket }) => {
                proof.ticket == *ticket && lease::remaining(ticket.start_ms, now) > 0
            }
            (Request::Submit { proof, ttl_ms }, Self::Installed { ticket, until }) => {
                proof.ticket == *ticket
                    && ticket.start_ms <= now
                    && (1000..=lease::WINDOW - lease::WRITE_BUDGET).contains(&ttl_ms)
                    && ttl_ms.is_multiple_of(1000)
                    && now < *until
                    && *until - now <= ttl_ms
                    && lease::deadline(ticket.start_ms).is_some_and(|limit| *until <= limit)
            }
            _ => false,
        }
    }
}
