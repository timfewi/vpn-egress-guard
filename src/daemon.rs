//! Single-owner controller. Only the read-only probe future runs concurrently
//! with commands. Closing discards it. No select! cancels a privileged write.
use crate::{
    catalog::{self, Catalog, Exit},
    control::{self, Code, Command, Health, Node, Operation, Permit, Response, Role},
    lease::{self, boottime},
    local::SystemApi,
    machine::{Decision, Machine, State, Ticket},
    policy::CONTROLLER,
    probe::Https,
    profile::{Intent, RuntimeProfile},
    provider::{self, Facts, Snapshot},
    routes::Observed,
    status,
    watch::Monitor,
    worker::{FAILED, Proof},
    writer_service::Client,
};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    net::UnixListener,
    signal::unix::{SignalKind, signal},
    sync::{Semaphore, mpsc, oneshot},
    task::JoinHandle,
    time::{MissedTickBehavior, interval},
};
use uuid::Uuid;

pub const EXPORT: &str = "/run/vpn-guard-status/status.json";
const INTENT: &str = "/var/lib/vpn-controller/intent.json";
const UNAVAILABLE: &str = "controller unavailable";
type Result<T> = std::result::Result<T, &'static str>;
type Sample = Snapshot<Observed>;
struct Call {
    permit: Permit,
    command: Command,
    reply: oneshot::Sender<Response>,
}
impl Call {
    fn current(&self) -> bool {
        !self.reply.is_closed() && self.permit.valid(self.command.operation())
    }
    fn answer(self, response: Response) {
        let _ = self.reply.send(response);
    }
    fn refuse(self, code: Code) {
        self.answer(Response::Error { code });
    }
}
struct Queue(mpsc::Sender<Call>);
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
fn listener() -> Result<std::os::unix::net::UnixListener> {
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
    if socket.local_addr().map_err(|_| UNAVAILABLE)?.as_pathname()
        != Some(Path::new(control::SOCKET))
    {
        return Err(UNAVAILABLE);
    }
    socket.set_nonblocking(true).map_err(|_| UNAVAILABLE)?;
    Ok(socket)
}
async fn accept(listener: UnixListener, queue: Queue) {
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

struct Check {
    task: JoinHandle<Result<(Sample, Facts)>>,
    proof: Proof,
    events: Uuid,
    call: Option<Call>,
}
impl Drop for Check {
    fn drop(&mut self) {
        self.task.abort();
    }
}
struct Controller {
    writer: Client,
    machine: Machine<Sample>,
    profile: RuntimeProfile,
    monitor: Arc<Monitor>,
    catalog: Catalog,
    boot: Uuid,
    intent: Option<Intent>,
    pending: Option<Check>,
    next: u64,
}
impl Controller {
    fn permitted(&self, intent: &Intent) -> bool {
        matches!(self.profile.intent(), Intent::Auto) || intent == self.profile.intent()
    }
    fn publish(&self) -> Result<()> {
        let now = boottime();
        status::publish(
            Path::new(EXPORT),
            self.boot,
            now,
            self.machine.state(now),
            self.machine.deadline(),
        )
    }
    fn invalidate_export(&self) {
        let _ = status::publish(
            Path::new(EXPORT),
            self.boot,
            boottime(),
            State::Unknown,
            None,
        );
    }
    fn cancel(&mut self) {
        if let Some(mut pending) = self.pending.take()
            && let Some(call) = pending.call.take()
        {
            call.refuse(Code::VerificationFailed);
        }
    }
    async fn close(&mut self, select: bool) -> Result<()> {
        self.cancel();
        self.intent = None;
        let epoch = if select {
            self.machine.select().ok_or(FAILED)?
        } else {
            self.machine.lock()
        };
        self.invalidate_export();
        let acknowledged = self.writer.close(epoch).await.is_ok();
        if !self.machine.confirm_close(epoch, acknowledged) {
            return Err(FAILED);
        }
        self.publish()
    }
    fn current(&self) -> bool {
        RuntimeProfile::load().is_ok_and(|p| p == self.profile) && self.monitor.stamp().is_ok()
    }
    async fn select(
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
    async fn begin(&mut self, mut call: Option<Call>) -> Result<()> {
        if self.pending.is_some() {
            return Err(UNAVAILABLE);
        }
        let start = boottime();
        let result = async {
            if !self.current() || call.as_ref().is_some_and(|c| !c.current()) {
                return Err(UNAVAILABLE);
            }
            let intent = self.intent.clone().ok_or(UNAVAILABLE)?;
            let monitor = self.monitor.clone();
            let before = provider::snapshot(&SystemApi, &*monitor, &intent).await?;
            let ticket = self
                .machine
                .begin(before.clone(), start)
                .map_err(|_| FAILED)?;
            let proof = Proof {
                ticket,
                profile: self.profile.stamp(),
                path: before.path.path,
            };
            self.writer.prepare(proof).await?;
            if monitor.stamp()? != before.path.events {
                return Err(UNAVAILABLE);
            }
            let events = before.path.events;
            let task = tokio::spawn(async move {
                let web = Https {
                    v4: before.path.path.v4,
                    v6: before.path.path.v6,
                };
                provider::inspect(&SystemApi, &*monitor, &intent, &web, &before).await
            });
            self.pending = Some(Check {
                proof,
                events,
                task,
                call: call.take(),
            });
            self.next = start.checked_add(lease::INTERVAL).ok_or(UNAVAILABLE)?;
            Ok(())
        }
        .await;
        if result.is_err() {
            self.close(false).await?;
            if let Some(call) = call {
                call.refuse(Code::VerificationFailed);
            }
        }
        Ok(())
    }
    async fn finish(&mut self, result: Result<(Sample, Facts)>) -> Result<()> {
        let mut pending = self.pending.take().ok_or(FAILED)?;
        let call = pending.call.take();
        let proof = pending.proof;
        let Ticket {
            epoch, start_ms, ..
        } = proof.ticket;
        let result = async {
            let (after, facts) = result?;
            let now = boottime();
            let valid = facts
                .evidence(
                    self.machine.epoch().generation,
                    epoch.generation,
                    now.checked_sub(start_ms).ok_or(FAILED)?,
                )
                .agrees()
                && self.current()
                && self.monitor.stamp()? == after.path.events
                && call.as_ref().is_none_or(Call::current);
            if self.machine.observe(proof.ticket, &after, valid, now)
                != Decision::Submit(proof.ticket)
            {
                return Err(FAILED);
            }
            let until = self.writer.submit(proof).await?;
            if !self.current()
                || self.monitor.stamp()? != after.path.events
                || call.as_ref().is_some_and(|c| !c.current())
            {
                return Err(FAILED);
            }
            self.machine
                .confirm_grant(proof.ticket, Some(until), boottime())
                .map_err(|_| FAILED)?;
            if call.as_ref().is_some_and(|c| {
                c.command.operation() == Operation::Select
                    || c.command.operation() == Operation::Verify
            }) {
                status::save(Path::new(INTENT), self.intent.as_ref().ok_or(FAILED)?)?;
            }
            self.publish()
        }
        .await;
        if result.is_err() {
            self.close(false).await?;
            if let Some(call) = call {
                call.refuse(Code::VerificationFailed);
            }
        } else if let Some(call) = call {
            call.answer(Response::Ok {});
        }
        Ok(())
    }
    async fn audit(&mut self) -> Result<()> {
        if !self.current() {
            return Err(UNAVAILABLE);
        }
        if self.machine.state(boottime()) == State::Unknown {
            return self.close(false).await;
        }
        self.writer
            .inspect(self.machine.epoch(), self.machine.deadline())
            .await?;
        Ok(())
    }
    async fn request(&mut self, call: Call) -> Result<()> {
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
    async fn drive(&mut self, mut queue: mpsc::Receiver<Call>) -> Result<()> {
        let mut term = signal(SignalKind::terminate()).map_err(|_| UNAVAILABLE)?;
        let mut tick = interval(Duration::from_millis(500));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut events = self.monitor.subscribe();
        // A saved choice is only intent. Reapply and verify after a new close.
        if let Some(intent) = status::restore(Path::new(INTENT), CONTROLLER) {
            if self.select(intent, None, None).await.is_ok() {
                self.begin(None).await?;
            } else {
                self.close(false).await?;
            }
        }
        let seen = *events.borrow_and_update();
        if self
            .pending
            .as_ref()
            .is_some_and(|p| seen != Some(p.events))
        {
            self.close(false).await?;
        }
        let mut last = (boottime(), std::time::Instant::now());
        loop {
            let now = boottime();
            if now.saturating_sub(last.0) > last.1.elapsed().as_millis() as u64 + 100 {
                return Err("unexpected resume");
            }
            last = (now, std::time::Instant::now());
            tokio::select! {
                biased;
                _=term.recv()=>return Ok(()),
                _=self.writer.lost()=>return Err(FAILED),
                changed=events.changed()=>{
                    if changed.is_err() || events.borrow().is_none(){return Err(UNAVAILABLE);}
                    if self.intent.is_some(){self.close(false).await?;}
                }
                _=tick.tick()=>{
                    self.audit().await?;
                    self.publish()?;
                    if self.intent.is_some() && self.pending.is_none() && boottime()>=self.next {self.begin(None).await?;}
                }
                call=queue.recv()=>{
                    let call=call.ok_or(UNAVAILABLE)?;
                    let selection=matches!(call.command,Command::Select{..}) || (matches!(call.command,Command::Verify{}) && self.intent.is_none());
                    self.request(call).await?;
                    // A selection can generate expected notifications before
                    // the sampled stamp. Later events must never be swallowed.
                    if selection && let Some(check)=self.pending.as_ref(){
                        let seen=*events.borrow_and_update();
                        if seen!=Some(check.events) || check.proof.ticket.epoch!=self.machine.epoch(){self.close(false).await?;}
                    }
                }
                completed=async {(&mut self.pending.as_mut().expect("guarded pending check").task).await}, if self.pending.is_some()=>{
                    self.finish(completed.unwrap_or(Err(UNAVAILABLE))).await?;
                }
            }
        }
    }
}

async fn launch(listener: UnixListener) -> Result<()> {
    let (writer, epoch) = Client::connect().await?;
    let mut machine = Machine::with_session(epoch.session);
    if !machine.confirm_close(epoch, true) {
        return Err(FAILED);
    }
    let boot = status::boot()?;
    status::publish(Path::new(EXPORT), boot, boottime(), State::Locked, None)?;
    let mut controller = Controller {
        writer,
        machine,
        boot,
        profile: RuntimeProfile::load()?,
        monitor: Arc::new(Monitor::open()?),
        catalog: Catalog::default(),
        intent: None,
        pending: None,
        next: 0,
    };
    let (tx, rx) = mpsc::channel(16);
    let server = tokio::spawn(accept(listener, Queue(tx)));
    let outcome = controller.drive(rx).await;
    server.abort();
    controller.invalidate_export();
    let closed = controller.close(false).await;
    if closed.is_err() {
        controller.invalidate_export();
        return Err(FAILED);
    }
    outcome
}
pub fn run() -> Result<()> {
    if rustix::process::geteuid().as_raw() != CONTROLLER {
        return Err(UNAVAILABLE);
    }
    // listenfd consumes the activation environment. Do this while single-threaded.
    let socket = listener()?;
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(16)
        .enable_all()
        .build()
        .map_err(|_| UNAVAILABLE)?
        .block_on(async { launch(UnixListener::from_std(socket).map_err(|_| UNAVAILABLE)?).await })
}
