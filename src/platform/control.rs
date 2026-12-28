//! Unix transport and lifetime-bound authorization. Wire decisions live in protocol.
use crate::{
    domain::policy::CONTROLLER,
    platform::wire::{self, Peer},
    protocol::control::{Code, Command, Operation, Request, Response, Role, SOCKET, authorize},
};
use std::{
    future::Future,
    os::fd::{AsFd, OwnedFd},
    path::Path,
    time::{Duration, Instant},
};
use tokio::{net::UnixStream, time::timeout};

const UNAVAILABLE: &str = "control unavailable";
const OP_TIME: Duration = Duration::from_secs(14);

pub struct Permit {
    peer: Peer,
    channel: OwnedFd,
    uid: u32,
    op: Operation,
    granted: Instant,
}
impl Permit {
    pub fn valid(&self, op: Operation) -> bool {
        use nix::poll::{PollFd, PollFlags, poll};
        // POLLHUP, not read EOF: a client may legitimately half-close.
        let mut fds = [PollFd::new(self.channel.as_fd(), PollFlags::empty())];
        self.op == op
            && self.granted.elapsed() < OP_TIME
            && self.peer.uid() == Ok(self.uid)
            && poll(&mut fds, 0u16) == Ok(0)
    }
}

/// The endpoint authenticates first. A backend maps the authenticated UID to
/// local permissions and receives a lifetime- and operation-bound permit.
pub trait Backend: Sync {
    fn role(&self, uid: u32) -> Role;
    fn delivery_failed(&self) {}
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
        channel: socket
            .as_fd()
            .try_clone_to_owned()
            .map_err(|_| Code::Unavailable)?,
        uid,
        op,
        granted: Instant::now(),
    };
    let result = timeout(OP_TIME, backend.execute(permit, command))
        .await
        .map_err(|_| {
            if matches!(op, Operation::Select | Operation::Verify | Operation::Lock) {
                backend.delivery_failed();
            }
            Code::Unavailable
        })?;
    if !result.matches(op) {
        return Err(Code::Unavailable);
    }
    Ok(result)
}
pub async fn handle(mut socket: UnixStream, backend: &impl Backend) -> Result<(), &'static str> {
    let result = dispatch(&mut socket, backend)
        .await
        .unwrap_or_else(|code| Response::Error { code });
    let delivery = timeout(Duration::from_secs(1), wire::send(&mut socket, &result))
        .await
        .unwrap_or(Err(UNAVAILABLE));
    if delivery.is_err() && matches!(result, Response::Ok {}) {
        backend.delivery_failed();
    }
    delivery
}

pub async fn call(path: &Path, command: Command) -> Result<Response, &'static str> {
    if !command.valid() || !path.is_absolute() {
        return Err("invalid request");
    }
    let op = command.operation();
    timeout(Duration::from_secs(17), async {
        let mut socket = UnixStream::connect(path).await.map_err(|e| {
            use std::io::ErrorKind::*;
            match e.kind() {
                PermissionDenied => "access denied, use root or an operator account",
                NotFound | ConnectionRefused => "controller is not running",
                _ => UNAVAILABLE,
            }
        })?;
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
