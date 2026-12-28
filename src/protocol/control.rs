//! The public v1 endpoint never accepts authority, policy, probe or grant data.
use crate::domain::{
    diagnosis::{Checks, Reason},
    identity::label,
    machine::State,
    policy::{OBSERVER, OPERATOR},
    profile::Mode,
};
use serde::{Deserialize, Serialize};
pub const SOCKET: &str = "/run/vpn-egress-guard/control.sock";
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Listing {
    pub handle: u32,
    pub name: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Operator,
    Observer,
    Unknown,
}
impl Role {
    pub fn from_uid(uid: u32) -> Self {
        match uid {
            0 | OPERATOR => Self::Operator,
            OBSERVER => Self::Observer,
            _ => Self::Unknown,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Status,
    Details,
    List,
    Select,
    Verify,
    Lock,
    Direct,
}
pub fn authorize(role: Role, op: Operation) -> bool {
    use Operation::*;
    matches!(
        (role, op),
        (Role::Observer, Status)
            | (
                Role::Operator,
                Status | Details | List | Select | Verify | Lock
            )
    )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u8,
    pub command: Command,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "command", rename_all = "snake_case")]
pub enum Command {
    Status {},
    Details {},
    List {},
    Lock {},
    Verify {},
    Select { node: Node },
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "mode", rename_all = "snake_case")]
pub enum Node {
    Auto {},
    Pinned { candidate: u32 },
    Named { name: String },
}
impl Command {
    pub fn operation(&self) -> Operation {
        match self {
            Self::Status {} => Operation::Status,
            Self::Details {} => Operation::Details,
            Self::List {} => Operation::List,
            Self::Lock {} => Operation::Lock,
            Self::Verify {} => Operation::Verify,
            Self::Select { .. } => Operation::Select,
        }
    }
    pub(crate) fn valid(&self) -> bool {
        match self {
            Self::Select {
                node: Node::Named { name },
            } => safe_name(name),
            Self::Select {
                node: Node::Pinned { candidate },
            } => *candidate != 0,
            _ => true,
        }
    }
}
/// The relay label that selects an exit without its provider domain.
pub fn relay(name: &str) -> &str {
    name.strip_suffix(".mullvad.ts.net").unwrap_or(name)
}
fn safe_name(s: &str) -> bool {
    let normalized = s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase();
    label(relay(&normalized))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    pub phase: State,
    pub lease_remaining_seconds: u64,
}
impl Health {
    fn valid(&self) -> bool {
        self.lease_remaining_seconds <= 10
            && (self.phase == State::Ready || self.lease_remaining_seconds == 0)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Selection {
    Automatic,
    Pinned,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Round {
    pub checks: Checks,
    pub age_seconds: u64,
}
/// Operators can list and select exits, so they may also read the current one.
/// Describes the latest finished round. Not evidence and not a grant.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Details {
    pub health: Health,
    pub mode: Mode,
    pub selection: Option<Selection>,
    pub exit: Option<String>,
    pub round: Option<Round>,
    pub reason: Option<Reason>,
    pub retry_seconds: Option<u64>,
}
impl Details {
    fn valid(&self) -> bool {
        let ready = self.health.phase == State::Ready;
        self.health.valid()
            && self.exit.as_deref().is_none_or(label)
            && !(ready && (self.reason.is_some() || self.retry_seconds.is_some()))
    }
}
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    Unauthorized,
    InvalidRequest,
    UnsupportedVersion,
    Unavailable,
    VerificationFailed,
    SelectionRemovalFailed,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "result", rename_all = "snake_case")]
pub enum Response {
    Ok {},
    Error { code: Code },
    Candidates { candidates: Vec<Listing> },
    Health { health: Health },
    Details { details: Details },
}
impl Response {
    pub(crate) fn matches(&self, op: Operation) -> bool {
        match self {
            Self::Error { .. } => true,
            Self::Ok {} => matches!(op, Operation::Lock | Operation::Verify | Operation::Select),
            Self::Health { health } => op == Operation::Status && health.valid(),
            Self::Details { details } => op == Operation::Details && details.valid(),
            Self::Candidates { candidates } => {
                op == Operation::List
                    && candidates.len() <= 1024
                    && candidates
                        .iter()
                        .all(|c| c.handle != 0 && safe_name(&c.name))
            }
        }
    }
}
