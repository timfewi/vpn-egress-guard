//! One bounded, big-endian JSON object per frame. Deadlines wrap whole exchanges.
use nix::{
    poll::{PollFd, PollFlags, poll},
    sys::socket::{getsockopt, sockopt::PeerPidfd},
};
use serde::{Serialize, de::DeserializeOwned};
use std::os::fd::{AsFd, OwnedFd};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UnixStream,
};

pub const MAX: usize = 65_536;
const FAILED: &str = "invalid frame";
const DENY: &str = "peer authentication failed";

/// A Tokio readiness bit can be stale after read_exact. Peek to re-arm it
/// without consuming the next header, or treating an idle peer as a fault.
pub async fn available(socket: &UnixStream) -> std::io::Result<()> {
    use nix::sys::socket::{MsgFlags, recv};
    use std::os::fd::AsRawFd;
    socket
        .async_io(tokio::io::Interest::READABLE, || {
            match recv(
                socket.as_raw_fd(),
                &mut [0u8],
                MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT,
            ) {
                Ok(0) => Err(std::io::ErrorKind::UnexpectedEof.into()),
                Ok(_) => Ok(()),
                Err(e) => Err(e.into()),
            }
        })
        .await
}

pub async fn receive<T: DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin),
) -> Result<T, &'static str> {
    let length = stream.read_u32().await.map_err(|_| FAILED)? as usize;
    if !(1..=MAX).contains(&length) {
        return Err(FAILED);
    }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await.map_err(|_| FAILED)?;
    crate::object(&bytes)
}
pub async fn send<T: Serialize>(
    stream: &mut (impl AsyncWrite + Unpin),
    value: &T,
) -> Result<(), &'static str> {
    let body = serde_json::to_vec(value).map_err(|_| FAILED)?;
    if !(1..=MAX).contains(&body.len()) || body.first() != Some(&b'{') {
        return Err(FAILED);
    }
    stream
        .write_u32(body.len() as u32)
        .await
        .map_err(|_| FAILED)?;
    stream.write_all(&body).await.map_err(|_| FAILED)?;
    stream.flush().await.map_err(|_| FAILED)
}

/// No client PID is looked up by name, and a reused numeric PID cannot
/// inherit an existing authorization. No fallback on unsupported kernels.
pub struct Peer {
    uid: u32,
    process: OwnedFd,
}
impl Peer {
    pub fn authenticate(socket: &UnixStream) -> Result<Self, &'static str> {
        let cred = socket.peer_cred().map_err(|_| DENY)?;
        if cred.pid().is_none_or(|pid| pid <= 0) {
            return Err(DENY);
        }
        let process = getsockopt(socket, PeerPidfd).map_err(|_| DENY)?;
        let peer = Self {
            uid: cred.uid(),
            process,
        };
        peer.uid()?;
        Ok(peer)
    }
    pub fn uid(&self) -> Result<u32, &'static str> {
        let mut fds = [PollFd::new(self.process.as_fd(), PollFlags::POLLIN)];
        if poll(&mut fds, 0u16).map_err(|_| DENY)? == 0 {
            Ok(self.uid)
        } else {
            Err(DENY)
        }
    }
}
