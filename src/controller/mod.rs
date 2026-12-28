//! Single-owner controller. Only the read-only probe future runs concurrently
//! with commands. Closing discards it. No select! cancels a privileged write.
mod commands;
pub mod goal;
pub mod journal;
pub mod scheduler;
mod verification;
mod worker_client;
use crate::{
    domain::{
        diagnosis::Reason,
        identity::{Observed, Stamp},
        lease::continuous,
        machine::{Machine, State},
        policy::CONTROLLER,
        profile::Intent,
    },
    platform::{
        clock::{boottime, sample},
        profile::RuntimeProfile,
        routes::{self, Source},
        status,
        watch::Monitor,
    },
    protocol::{
        control::{Code, Command},
        status::EXPORT,
        worker::FAILED,
    },
    provider::{
        Snapshot,
        catalog::{Catalog, Exit},
    },
};
use commands::{Call, accept, listener};
use goal::Goal;
use journal::Journal;
use scheduler::{Dispatch, Interlock, Scheduler};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    net::UnixListener,
    signal::unix::{SignalKind, signal},
    sync::{Notify, watch},
    time::sleep,
};
use uuid::Uuid;
use verification::Check;
use worker_client::Client;

const INTENT: &str = "/var/lib/vpn-egress-guard/intent.json";
const UNAVAILABLE: &str = "controller unavailable";
type Result<T> = std::result::Result<T, &'static str>;
type Sample = Snapshot<Observed>;
struct Controller {
    writer: Client,
    interlock: Interlock,
    clocks: (u64, u64),
    machine: Machine<Sample>,
    profile: RuntimeProfile,
    resolver: Stamp,
    monitor: Arc<Monitor>,
    catalog: Catalog,
    boot: Uuid,
    goal: Option<Goal>,
    intent: Option<Intent>,
    selected: Option<Exit>,
    journal: Journal,
    pending: Option<Check>,
    next: u64,
}
impl Controller {
    /// Start of the next check, or of the next attempt after a closure.
    fn target(&self) -> Option<u64> {
        let wanted = self.intent.is_some() || self.goal.is_some();
        (wanted && self.pending.is_none()).then_some(self.next)
    }
    /// Bring the next attempt forward, never postpone it.
    fn settle(&mut self) {
        self.next = self.next.min(boottime().saturating_add(goal::SETTLE));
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
        self.selected = None;
        self.next = boottime().saturating_add(goal::RETRY);
        let epoch = if select {
            self.machine.select().ok_or(FAILED)?
        } else {
            self.machine.lock()
        };
        self.invalidate_export();
        let acknowledged = self.writer.close(epoch).await.is_ok();
        if self.machine.confirm_close(epoch, acknowledged) {
            return self.publish();
        }
        if select {
            return Err(FAILED);
        }
        self.reconnect().await
    }
    /// The worker ends a session on any doubt, including a route change under
    /// a grant. It confirms closure before it offers another session.
    async fn reconnect(&mut self) -> Result<()> {
        let epoch = self.writer.renew().await?;
        self.machine = scheduler::session(epoch)?;
        self.publish()
    }
    fn current(&self) -> bool {
        continuous(self.clocks, sample())
            && RuntimeProfile::load().is_ok_and(|p| p == self.profile)
            && self
                .monitor
                .resolver_file()
                .is_ok_and(|(_, stamp)| stamp == self.resolver)
            && self.monitor.stamp().is_ok()
    }
    // A queued lock owns the next close. Do not spend another writer round
    // trip recovering an interrupted read immediately before that close.
    async fn recover(&mut self) -> Result<()> {
        if self.interlock.pending() {
            self.cancel();
            self.intent = None;
            self.invalidate_export();
            Ok(())
        } else {
            self.close(false).await
        }
    }
    async fn audit(&mut self) -> Result<()> {
        if !self.current() {
            return Err(UNAVAILABLE);
        }
        if self.machine.state(boottime()) == State::Unknown {
            self.journal.closed(Reason::Enforcement);
            return self.close(false).await;
        }
        let inspected = self
            .writer
            .inspect(self.machine.epoch(), self.machine.deadline())
            .await;
        if inspected.is_err() {
            self.journal.closed(Reason::Enforcement);
            return self.close(false).await;
        }
        if !self.current() {
            return Err(UNAVAILABLE);
        }
        Ok(())
    }
    /// A selection can generate expected notifications before the sampled
    /// stamp. Later events must never be swallowed.
    async fn reconcile(&mut self, events: &mut watch::Receiver<Option<Uuid>>) -> Result<()> {
        let Some(check) = &self.pending else {
            return Ok(());
        };
        let seen = *events.borrow_and_update();
        if seen == Some(check.events) && check.proof.ticket.epoch == self.machine.epoch() {
            return Ok(());
        }
        self.journal.closed(Reason::NetworkChanged);
        self.recover().await?;
        self.settle();
        Ok(())
    }
    async fn drive(&mut self, mut queue: Scheduler<Call>, fault: Arc<Notify>) -> Result<()> {
        let mut term = signal(SignalKind::terminate()).map_err(|_| UNAVAILABLE)?;
        let mut periodic = 0;
        let mut events = self.monitor.subscribe();
        loop {
            if !continuous(self.clocks, sample()) {
                return Err("unexpected resume");
            }
            let waiting = self.intent.is_some() || self.goal.is_some();
            let delay = scheduler::audit_delay(boottime(), periodic, self.target());
            let audit = async {
                // A due audit must win against an always-ready normal queue.
                if delay > 0 {
                    sleep(Duration::from_millis(delay)).await;
                }
            };
            let changed = async {
                // Monitor health is also sampled on every audit and before
                // selection. Ignore harmless churn only while nothing is wanted.
                if !waiting {
                    std::future::pending::<()>().await;
                }
                events.changed().await.map_err(|_| UNAVAILABLE)?;
                events.borrow().ok_or(UNAVAILABLE).map(|_| ())
            };
            let completed = async {
                match self.pending.as_mut() {
                    Some(check) => (&mut check.task).await.unwrap_or(Err(UNAVAILABLE)),
                    None => std::future::pending().await,
                }
            };
            let item = tokio::select! {
                biased;
                _=term.recv()=>return Ok(()),
                _=fault.notified()=>return Err(FAILED),
                _=self.writer.lost()=>None,
                item=queue.next(changed,audit,completed)=>Some(item?),
            };
            let Some(item) = item else {
                self.journal.closed(Reason::Enforcement);
                self.close(false).await?;
                continue;
            };
            match item {
                Dispatch::Lock(call) => {
                    // A lost public caller must not turn a cancelled check into
                    // a renewal. Terminating also retires the worker session.
                    if !call.current() {
                        self.release()?;
                        return Err(UNAVAILABLE);
                    }
                    self.request(call).await?;
                    queue.finish_lock()?;
                }
                Dispatch::Changed => {
                    if self.intent.is_some() {
                        self.journal.closed(Reason::NetworkChanged);
                        self.close(false).await?;
                    } else {
                        self.journal.changed();
                    }
                    self.settle();
                }
                Dispatch::Audit => {
                    self.audit().await?;
                    if self.interlock.pending() {
                        continue;
                    }
                    self.publish()?;
                    let due = self
                        .target()
                        .is_some_and(|target| boottime() >= scheduler::recheck_at(target));
                    if due && self.intent.is_some() {
                        self.begin(None).await?;
                    } else if due {
                        self.resume().await?;
                        self.reconcile(&mut events).await?;
                    }
                    // Avoid an immediate second audit after a slow exchange.
                    periodic = boottime().checked_add(500).ok_or(UNAVAILABLE)?;
                }
                Dispatch::Command(call) => {
                    let selection = matches!(call.command, Command::Select { .. })
                        || (matches!(call.command, Command::Verify {}) && self.intent.is_none());
                    self.request(call).await?;
                    if selection {
                        self.reconcile(&mut events).await?;
                    }
                }
                Dispatch::Completed(result) => self.finish(result).await?,
            }
        }
    }
}

async fn launch(listener: UnixListener) -> Result<()> {
    let clocks = sample();
    let boot = status::boot()?;
    status::publish(Path::new(EXPORT), boot, boottime(), State::Unknown, None)?;
    let (writer, epoch) = Client::connect().await?;
    let machine = scheduler::session(epoch)?;
    let (tx, rx, interlock) = scheduler::inbox();
    let profile = RuntimeProfile::load()?;
    let goal = goal::at_start(
        profile.mode,
        profile.intent(),
        Path::new(INTENT),
        CONTROLLER,
    )?;
    let monitor = Arc::new(Monitor::open(profile.dhcp.clone())?);
    // Keep the preflighted resolver identity even between verification attempts.
    let (bytes, resolver) = monitor.resolver_file()?;
    routes::resolver(&bytes)?;
    status::publish(Path::new(EXPORT), boot, boottime(), State::Locked, None)?;
    let mut controller = Controller {
        writer,
        clocks,
        interlock,
        machine,
        boot,
        profile,
        resolver,
        monitor,
        catalog: Catalog::default(),
        journal: if goal.is_some() {
            Journal::default()
        } else {
            Journal::held()
        },
        goal,
        intent: None,
        selected: None,
        pending: None,
        next: 0,
    };
    let fault = Arc::new(Notify::new());
    let server = tokio::spawn(accept(listener, tx, fault.clone()));
    let outcome = controller.drive(rx, fault).await;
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
