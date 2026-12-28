//! Bounded public queue, operation permissions and command dispatch.
use crate::{
    controller::{Controller, INTENT, Result, UNAVAILABLE},
    domain::profile::Intent,
    platform::{
        clock::boottime,
        control::{self, Permit},
        status,
    },
    protocol::control::{Code, Command, Health, Node, Response, Role, SOCKET},
    provider::{
        catalog::{self, Exit},
        local::SystemApi,
    },
};
use std::{path::Path, sync::Arc};
use tokio::{
    net::UnixListener,
    sync::{Semaphore, mpsc, oneshot},
};
pub(super) struct Call {
    permit: Permit,
    pub(super) command: Command,
    reply: oneshot::Sender<Response>,
}
impl Call {
    pub(super) fn current(&self) -> bool {
        !self.reply.is_closed() && self.permit.valid(self.command.operation())
    }
    pub(super) fn answer(self, response: Response) {
        let _ = self.reply.send(response);
    }
    pub(super) fn refuse(self, code: Code) {
        self.answer(Response::Error { code });
    }
}
pub(super) struct Queue(pub(super) mpsc::Sender<Call>);
impl control::Backend for Queue {
    fn role(&self, uid: u32) -> Role {
        Role::from_uid(uid)
    }
    async fn execute(&self, permit: Permit, command: Command) -> Response {
        let (reply, rx) = oneshot::channel();
        let unavailable = Response::Error {
            code: Code::Unavailable,
        };
        if self
            .0
            .try_send(Call {
                permit,
                command,
                reply,
            })
            .is_err()
        {
            return unavailable;
        }
        rx.await.unwrap_or(unavailable)
    }
}
pub(super) fn listener() -> Result<std::os::unix::net::UnixListener> {
    if std::env::var("LISTEN_FDS").as_deref() != Ok("1")
        || std::env::var("LISTEN_PID")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            != Some(std::process::id())
        || std::env::var_os("LISTEN_FDS_FIRST_FD").is_some()
    {
        return Err(UNAVAILABLE);
    }
    let mut passed = listenfd::ListenFd::from_env();
    if passed.len() != 1 {
        return Err(UNAVAILABLE);
    }
    let socket = passed
        .take_unix_listener(0)
        .map_err(|_| UNAVAILABLE)?
        .ok_or(UNAVAILABLE)?;
    if socket.local_addr().map_err(|_| UNAVAILABLE)?.as_pathname() != Some(Path::new(SOCKET)) {
        return Err(UNAVAILABLE);
    }
    socket.set_nonblocking(true).map_err(|_| UNAVAILABLE)?;
    Ok(socket)
}
pub(super) async fn accept(listener: UnixListener, queue: Queue) {
    let queue = Arc::new(queue);
    let limit = Arc::new(Semaphore::new(32));
    while let Ok((socket, _)) = listener.accept().await {
        let Ok(slot) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let backend = queue.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let _ = control::handle(socket, &*backend).await;
        });
    }
}

impl Controller {
    pub(super) async fn select(
        &mut self,
        intent: Intent,
        expected: Option<Exit>,
        call: Option<&Call>,
    ) -> Result<()> {
        if !self.permitted(&intent) {
            return Err(UNAVAILABLE);
        }
        self.close(true).await?;
        if call.is_some() {
            status::forget(Path::new(INTENT))?;
        }
        if !self.current() || call.is_some_and(|c| !c.current()) {
            return Err(UNAVAILABLE);
        }
        // Never start a preference write until closure has been acknowledged.
        catalog::apply_if(&SystemApi, &intent, expected.as_ref(), || {
            self.current() && call.is_none_or(Call::current)
        })
        .await?;
        if !self.current() || call.is_some_and(|c| !c.current()) {
            return Err(UNAVAILABLE);
        }
        self.intent = Some(intent);
        Ok(())
    }
    async fn resolve(&mut self, node: &Node) -> Result<(Intent, Option<Exit>)> {
        let chosen = match node {
            Node::Auto {} => return Ok((Intent::Auto, None)),
            Node::Pinned { candidate } => self.catalog.by_handle(*candidate),
            Node::Named { name } => {
                self.catalog.refresh(&SystemApi).await?;
                self.catalog.by_name(name)
            }
        }
        .ok_or(UNAVAILABLE)?;
        Ok((Intent::Pinned(chosen.id.clone()), Some(chosen)))
    }
    pub(super) async fn request(&mut self, call: Call) -> Result<()> {
        if !call.current() {
            call.refuse(Code::Unauthorized);
            return Ok(());
        }
        match &call.command {
            Command::Status {} => {
                self.audit().await?;
                let now = boottime();
                let health = Health {
                    phase: self.machine.state(now),
                    lease_remaining_seconds: self
                        .machine
                        .deadline()
                        .unwrap_or(0)
                        .saturating_sub(now)
                        / 1000,
                };
                call.answer(Response::Health { health });
            }
            Command::List {} => match self.catalog.refresh(&SystemApi).await {
                Ok(candidates) if call.current() => {
                    call.answer(Response::Candidates { candidates })
                }
                _ => {
                    self.close(false).await?;
                    call.refuse(Code::Unavailable);
                }
            },
            Command::Lock {} => {
                // Clear any durable hint even if acknowledgement is lost.
                let closed = self.close(false).await;
                let forgotten = status::forget(Path::new(INTENT));
                closed?;
                if forgotten.is_err() {
                    call.refuse(Code::SelectionRemovalFailed);
                } else {
                    call.answer(Response::Ok {});
                }
            }
            Command::Verify {} => {
                if self.pending.is_some() {
                    call.refuse(Code::Unavailable);
                    return Ok(());
                }
                if self.intent.is_none()
                    && self
                        .select(self.profile.intent().clone(), None, Some(&call))
                        .await
                        .is_err()
                {
                    self.close(false).await?;
                    call.refuse(Code::Unavailable);
                    return Ok(());
                }
                self.begin(Some(call)).await?;
            }
            Command::Select { node } => {
                let Ok((intent, expected)) = self.resolve(node).await else {
                    self.close(false).await?;
                    call.refuse(Code::InvalidRequest);
                    return Ok(());
                };
                if self.select(intent, expected, Some(&call)).await.is_err() {
                    self.close(false).await?;
                    call.refuse(Code::Unavailable);
                    return Ok(());
                }
                self.begin(Some(call)).await?;
            }
        }
        Ok(())
    }
}
