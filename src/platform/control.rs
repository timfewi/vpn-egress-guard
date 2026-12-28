//! Unix transport and lifetime-bound authorization. Wire decisions live in protocol.
use crate::{
    domain::policy::CONTROLLER,
    platform::wire::{self, Peer},
    protocol::control::{Code, Command, Operation, Request, Response, Role, SOCKET, authorize},
};
use std::{
    future::Future,
    path::Path,
    time::{Duration, Instant},
};
use tokio::{net::UnixStream, time::timeout};

const UNAVAILABLE: &str = "control unavailable";
const OP_TIME: Duration = Duration::from_secs(14);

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
