//! Bounded public queue, operation permissions and command dispatch.
use crate::{
    controller::{
        Controller, INTENT, Result, UNAVAILABLE,
        goal::Goal,
        journal::Journal,
        scheduler::{Admission, Gate},
    },
    domain::{
        diagnosis::Reason,
        machine::State,
        policy::OPERATOR,
        profile::{Choice, Intent, Mode},
    },
    platform::{
        clock::boottime,
        control::{self, Permit},
        status,
    },
    protocol::control::{
        Code, Command, Details, Health, Node, Response, Role, Round, SOCKET, Selection,
    },
    provider::{
        catalog::{self, Exit},
        local::SystemApi,
    },
};
use std::{path::Path, sync::Arc};
use tokio::{
    net::UnixListener,
    sync::{Notify, Semaphore, oneshot},
};
pub(super) struct Call {
    permit: Permit,
    pub(super) command: Command,
    reply: oneshot::Sender<Response>,
    fault: Arc<Notify>,
}
impl Call {
    pub(super) fn current(&self) -> bool {
        !self.reply.is_closed() && self.permit.valid(self.command.operation())
    }
    pub(super) fn answer(self, response: Response) {
        if matches!(self.reply.send(response), Err(Response::Ok {})) {
            self.fault.notify_one();
        }
    }
    pub(super) fn refuse(self, code: Code) {
        self.answer(Response::Error { code });
    }
}
struct Queue(Gate<Call>, Arc<Notify>);
impl control::Backend for Queue {
    fn delivery_failed(&self) {
        self.1.notify_one();
    }
    fn role(&self, uid: u32) -> Role {
        Role::from_uid(uid)
    }
    async fn execute(&self, permit: Permit, command: Command) -> Response {
        let (reply, rx) = oneshot::channel();
        let unavailable = Response::Error {
            code: Code::Unavailable,
        };
        let urgent = matches!(command, Command::Lock {});
        if self
            .0
            .offer(
                Call {
                    permit,
                    command,
                    reply,
                    fault: self.1.clone(),
                },
                urgent,
            )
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
pub(super) async fn accept(
    listener: UnixListener,
    queue: Arc<Admission<Call>>,
    fault: Arc<Notify>,
) {
    let limit = Arc::new(Semaphore::new(28));
    let operators = Arc::new(Semaphore::new(4));
    while let Ok((socket, _)) = listener.accept().await {
        let backend = Queue(queue.connection(), fault.clone());
        let privileged = socket
            .peer_cred()
            .is_ok_and(|peer| matches!(peer.uid(), 0 | OPERATOR));
        let Ok(slot) = limit.clone().try_acquire_owned().or_else(|e| {
            if privileged {
                operators.clone().try_acquire_owned()
            } else {
                Err(e)
            }
        }) else {
            continue;
        };
        tokio::spawn(async move {
            let _slot = slot;
            let _ = control::handle(socket, &backend).await;
        });
    }
}

impl Controller {
    /// Without a call, repeat an earlier choice. An exit that Tailscale
    /// already uses is only verified again, not requested again.
    async fn select(
        &mut self,
        intent: Intent,
        expected: Option<Exit>,
        call: Option<&Call>,
    ) -> Result<()> {
        let wanted = || call.is_none_or(Call::current);
        if !self.profile.intent().permits(&intent) || self.interlock.pending() || !wanted() {
            return Err(UNAVAILABLE);
        }
        self.close(true).await?;
        self.journal.aim(&intent);
        let unchanged = match call {
            Some(call) => {
                self.adopt(call, &intent)?;
                false
            }
            None => self
                .interlock
                .read(catalog::current(&SystemApi, &intent))
                .await
                .is_ok(),
        };
        if !unchanged {
            self.interlock
                .preferences(
                    self.machine.state(boottime()),
                    &SystemApi,
                    &intent,
                    expected.as_ref(),
                    || self.current() && wanted(),
                )
                .await?;
        }
        self.selected = expected;
        self.intent = Some(intent);
        Ok(())
    }
    /// In auto mode an operator's selection survives failed checks and
    /// restarts. Verifying after a lock returns to the profile's choice.
    fn adopt(&mut self, call: &Call, intent: &Intent) -> Result<()> {
        let record = Path::new(INTENT);
        let selected = matches!(call.command, Command::Select { .. });
        if self.profile.mode == Mode::Manual {
            return status::forget(record);
        }
        if selected {
            status::save(record, &Choice::Selected(intent.clone()))?;
        } else if self.goal.is_none() {
            status::forget(record)?;
        } else {
            return Ok(());
        }
        self.goal = Some(Goal::new(intent.clone()));
        Ok(())
    }
    /// An admitted lock outlives this process, even if its caller has gone.
    pub(super) fn release(&mut self) -> Result<()> {
        self.goal = None;
        self.journal = Journal::held();
        let record = Path::new(INTENT);
        match self.profile.mode {
            Mode::Auto => status::save(record, &Choice::Locked),
            Mode::Manual => status::forget(record),
        }
    }
    pub(super) async fn resume(&mut self) -> Result<()> {
        let Some(goal) = self.goal.as_mut() else {
            return Ok(());
        };
        if goal.exhausted()
            && let Ok(exit) = self.interlock.read(catalog::successor(&SystemApi)).await
        {
            goal.replace(exit.id);
        }
        let intent = goal.intent().clone();
        if self.select(intent, None, None).await.is_err() {
            self.journal.unavailable(boottime());
            return self.recover().await;
        }
        self.begin(None).await
    }
    async fn resolve(&mut self, node: &Node) -> Result<(Intent, Option<Exit>)> {
        let chosen = match node {
            Node::Auto {} => return Ok((Intent::Auto, None)),
            Node::Pinned { candidate } => self.catalog.by_handle(*candidate),
            Node::Named { name } => {
                self.interlock
                    .read(self.catalog.refresh(&SystemApi))
                    .await?;
                self.catalog.by_name(name)
            }
        }
        .ok_or(UNAVAILABLE)?;
        Ok((Intent::Pinned(chosen.id.clone()), Some(chosen)))
    }
    fn health(&self, now: u64) -> Health {
        Health {
            phase: self.machine.state(now),
            lease_remaining_seconds: self.machine.deadline().unwrap_or(0).saturating_sub(now)
                / 1000,
        }
    }
    /// Read what is already known. This neither checks nor changes anything.
    fn details(&self) -> Details {
        let now = boottime();
        let health = self.health(now);
        let ready = health.phase == State::Ready;
        let automatic = match (&self.goal, &self.intent) {
            (Some(goal), _) => Some(goal.automatic()),
            (None, Some(intent)) => Some(*intent == Intent::Auto),
            (None, None) => None,
        };
        Details {
            health,
            mode: self.profile.mode,
            selection: automatic.map(|automatic| {
                if automatic {
                    Selection::Automatic
                } else {
                    Selection::Pinned
                }
            }),
            exit: self.journal.exit().map(Into::into),
            round: self.journal.round().map(|(checks, finished)| Round {
                checks,
                age_seconds: now.saturating_sub(finished) / 1000,
            }),
            reason: self.journal.reason().filter(|_| !ready),
            retry_seconds: self
                .target()
                .filter(|_| !ready)
                .map(|target| target.saturating_sub(now).div_ceil(1000)),
        }
    }
    pub(super) async fn request(&mut self, call: Call) -> Result<()> {
        if !call.current() {
            if matches!(call.command, Command::Lock {}) {
                return Err(UNAVAILABLE);
            }
            call.refuse(Code::Unauthorized);
            return Ok(());
        }
        match &call.command {
            Command::Status {} => {
                self.audit().await?;
                let health = self.health(boottime());
                call.answer(Response::Health { health });
            }
            Command::Details {} => {
                let details = self.details();
                call.answer(Response::Details { details });
            }
            Command::List {} => match self.interlock.read(self.catalog.refresh(&SystemApi)).await {
                Ok(candidates) if call.current() => {
                    call.answer(Response::Candidates { candidates })
                }
                _ => {
                    self.journal.closed(Reason::Incomplete);
                    self.recover().await?;
                    call.refuse(Code::Unavailable);
                }
            },
            Command::Lock {} => {
                // Record the lock even if acknowledgement of closure is lost.
                let closed = self.close(false).await;
                let recorded = self.release();
                closed?;
                if recorded.is_err() {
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
                let configured = self.profile.intent();
                let intent = self.goal.as_ref().map_or(configured, Goal::intent).clone();
                if self.intent.is_none() && self.select(intent, None, Some(&call)).await.is_err() {
                    self.journal.unavailable(boottime());
                    self.recover().await?;
                    call.refuse(Code::Unavailable);
                    return Ok(());
                }
                self.begin(Some(call)).await?;
            }
            Command::Select { node } => {
                let Ok((intent, expected)) = self.resolve(node).await else {
                    self.journal.unavailable(boottime());
                    self.recover().await?;
                    call.refuse(Code::InvalidRequest);
                    return Ok(());
                };
                if self.select(intent, expected, Some(&call)).await.is_err() {
                    self.journal.unavailable(boottime());
                    self.recover().await?;
                    call.refuse(Code::Unavailable);
                    return Ok(());
                }
                self.begin(Some(call)).await?;
            }
        }
        Ok(())
    }
}
