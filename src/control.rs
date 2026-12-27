//! The public v1 endpoint never accepts authority, policy, probe or grant data.
use crate::{
    catalog::Listing,
    machine::State,
    policy::{CONTROLLER, OBSERVER, OPERATOR},
    wire::{self, Peer},
};
use serde::{Deserialize, Serialize};
use std::{
    future::Future,
    path::Path,
    time::{Duration, Instant},
};
use tokio::{net::UnixStream, time::timeout};

pub const SOCKET: &str = "/run/vpn-controller/control.sock";
const UNAVAILABLE: &str = "control unavailable";
const OP_TIME: Duration = Duration::from_secs(14);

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
    fn valid(&self) -> bool {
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
    crate::probe::label(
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
    fn matches(&self, op: Operation) -> bool {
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

pub struct Permit {
    peer: Peer,
    uid: u32,
    op: Operation,
    granted: Instant,
}
impl Permit {
    pub fn valid(&self, op: Operation) -> bool {
        self.op == op && self.granted.elapsed() < OP_TIME && self.peer.uid() == Ok(self.uid)
    }
}

/// The endpoint authenticates first. A backend maps the authenticated UID to
/// local permissions and receives a lifetime- and operation-bound permit.
pub trait Backend: Sync {
    fn role(&self, uid: u32) -> Role;
    fn execute(&self, permit: Permit, command: Command) -> impl Future<Output = Response> + Send;
}
async fn dispatch(socket: &mut UnixStream, backend: &impl Backend) -> Result<Response, Code> {
    let peer = Peer::authenticate(socket).map_err(|_| Code::Unauthorized)?;
    let Request { version, command } = timeout(Duration::from_secs(1), wire::receive(socket))
        .await
        .map_err(|_| Code::InvalidRequest)?
        .map_err(|_| Code::InvalidRequest)?;
    if version != 1 {
        return Err(Code::UnsupportedVersion);
    }
    if !command.valid() {
        return Err(Code::InvalidRequest);
    }
    let uid = peer.uid().map_err(|_| Code::Unauthorized)?;
    let op = command.operation();
    if !authorize(backend.role(uid), op) {
        return Err(Code::Unauthorized);
    }
    let permit = Permit {
        peer,
        uid,
        op,
        granted: Instant::now(),
    };
    let result = timeout(OP_TIME, backend.execute(permit, command))
        .await
        .map_err(|_| Code::Unavailable)?;
    if !result.matches(op) {
        return Err(Code::Unavailable);
    }
    Ok(result)
}
pub async fn handle(mut socket: UnixStream, backend: &impl Backend) -> Result<(), &'static str> {
    let result = dispatch(&mut socket, backend)
        .await
        .unwrap_or_else(|code| Response::Error { code });
    timeout(Duration::from_secs(1), wire::send(&mut socket, &result))
        .await
        .map_err(|_| UNAVAILABLE)?
}

pub async fn call(path: &Path, command: Command) -> Result<Response, &'static str> {
    if !command.valid() || !path.is_absolute() {
        return Err("invalid request");
    }
    let op = command.operation();
    timeout(Duration::from_secs(17), async {
        let mut socket = UnixStream::connect(path).await.map_err(|_| UNAVAILABLE)?;
        let uid = socket.peer_cred().map_err(|_| UNAVAILABLE)?.uid();
        // Socket activation creates the default listener as root. An explicit
        // alternate socket is a client-selected local peer, not daemon trust.
        if !matches!(uid, 0 | CONTROLLER)
            && (path == Path::new(SOCKET) || uid != rustix::process::geteuid().as_raw())
        {
            return Err(UNAVAILABLE);
        }
        wire::send(
            &mut socket,
            &Request {
                version: 1,
                command,
            },
        )
        .await?;
        let response: Response = wire::receive(&mut socket).await?;
        response.matches(op).then_some(response).ok_or(UNAVAILABLE)
    })
    .await
    .map_err(|_| UNAVAILABLE)?
}
