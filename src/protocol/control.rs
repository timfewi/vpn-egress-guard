//! The public v1 endpoint never accepts authority, policy, probe or grant data.
use crate::domain::{
    identity::label,
    machine::State,
    policy::{OBSERVER, OPERATOR},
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
        (Role::Observer, Status) | (Role::Operator, Status | List | Select | Verify | Lock)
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
fn safe_name(s: &str) -> bool {
    let normalized = s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase();
    label(
        normalized
            .strip_suffix(".mullvad.ts.net")
            .unwrap_or(&normalized),
    )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    pub phase: State,
    pub lease_remaining_seconds: u64,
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
}
impl Response {
    pub(crate) fn matches(&self, op: Operation) -> bool {
        match self {
            Self::Error { .. } => true,
            Self::Ok {} => matches!(op, Operation::Lock | Operation::Verify | Operation::Select),
            Self::Health { health } => {
                op == Operation::Status
                    && health.lease_remaining_seconds <= 10
                    && (health.phase == State::Ready || health.lease_remaining_seconds == 0)
            }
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
