//! The unprivileged half of the typed worker channel. No effect adapter.
use crate::{
    domain::{
        lease,
        machine::{Epoch, Ticket},
        policy::{CONTROLLER, WORKER},
    },
    platform::{
        clock::boottime,
        private_channel::{read, send},
        wire::{self, Peer},
    },
    protocol::worker::{FAILED, Proof, Receipt, Request, SOCKET},
};
use rustix::process::geteuid;
use std::time::Duration;
use tokio::{net::UnixStream, time::timeout};
const EXCHANGE: Duration = Duration::from_millis(2800);

/// Only controller orchestration can create the real client. A failed or
/// ambiguous exchange retires the stream rather than reusing its framing.
pub struct Client {
    socket: UnixStream,
    peer: Peer,
    valid: bool,
}
impl Client {
    pub async fn connect() -> Result<(Self, Epoch), &'static str> {
        if geteuid().as_raw() != CONTROLLER {
            return Err(FAILED);
        }
        timeout(EXCHANGE, async {
            let mut socket = UnixStream::connect(SOCKET).await.map_err(|_| FAILED)?;
            let peer = Peer::authenticate(&socket)?;
            if peer.uid() != Ok(WORKER) {
                return Err(FAILED);
            }
            let Receipt::Closed { epoch } = read(&mut socket).await? else {
                return Err(FAILED);
            };
            if epoch.generation != 0 || epoch.session.is_nil() {
                return Err(FAILED);
            }
            Ok((
                Self {
                    socket,
                    peer,
                    valid: true,
                },
                epoch,
            ))
        })
        .await
        .map_err(|_| FAILED)?
    }
    pub async fn lost(&self) {
        let _ = wire::available(&self.socket).await;
    }
    async fn exchange(&mut self, request: Request) -> Result<Receipt, &'static str> {
        if !self.valid || self.peer.uid() != Ok(WORKER) {
            return Err(FAILED);
        }
        self.valid = false;
        let result = timeout(EXCHANGE, async {
            send(&mut self.socket, request).await?;
            read(&mut self.socket).await
        })
        .await
        .map_err(|_| FAILED)??;
        self.valid = self.peer.uid() == Ok(WORKER)
            && match (&request, &result) {
                (Request::Close { epoch }, Receipt::Closed { epoch: actual })
                | (Request::Inspect { epoch }, Receipt::Status { epoch: actual, .. }) => {
                    epoch == actual
                }
                (Request::Prepare { proof }, Receipt::Prepared { ticket })
                | (Request::Submit { proof, .. }, Receipt::Installed { ticket, .. }) => {
                    proof.ticket == *ticket
                }
                _ => false,
            };
        self.valid.then_some(result).ok_or(FAILED)
    }
    pub async fn close(&mut self, epoch: Epoch) -> Result<(), &'static str> {
        (self.exchange(Request::Close { epoch }).await? == Receipt::Closed { epoch })
            .then_some(())
            .ok_or(FAILED)
    }
    pub async fn inspect(&mut self, epoch: Epoch, until: Option<u64>) -> Result<(), &'static str> {
        (self.exchange(Request::Inspect { epoch }).await? == Receipt::Status { epoch, until })
            .then_some(())
            .ok_or(FAILED)
    }
    pub async fn prepare(&mut self, proof: Proof) -> Result<(), &'static str> {
        (self.exchange(Request::Prepare { proof }).await?
            == Receipt::Prepared {
                ticket: proof.ticket,
            })
        .then_some(())
        .ok_or(FAILED)
    }
    pub async fn submit(&mut self, proof: Proof) -> Result<u64, &'static str> {
        let Ticket { start_ms, .. } = proof.ticket;
        // Reserve transit and independent resampling time beyond the write
        // budget. The worker derives its own upper bound at submission.
        let ttl_ms = lease::remaining(start_ms, boottime()).saturating_sub(500) / 1000 * 1000;
        if ttl_ms == 0 {
            return Err(FAILED);
        }
        match self.exchange(Request::Submit { proof, ttl_ms }).await? {
            Receipt::Installed { ticket, until } if ticket == proof.ticket => Ok(until),
            _ => Err(FAILED),
        }
    }
}
