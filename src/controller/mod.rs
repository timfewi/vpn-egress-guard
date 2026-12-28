//! Single-owner controller. Only the read-only probe future runs concurrently
//! with commands. Closing discards it. No select! cancels a privileged write.
mod commands;
mod verification;
mod worker_client;
use crate::{
    domain::{
        identity::Observed,
        machine::{Machine, State},
        policy::CONTROLLER,
        profile::Intent,
    },
    platform::{clock::boottime, profile::RuntimeProfile, status, watch::Monitor},
    protocol::{
        control::{Code, Command},
        status::EXPORT,
        worker::FAILED,
    },
    provider::{Snapshot, catalog::Catalog},
};
use commands::{Call, Queue, accept, listener};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    net::UnixListener,
    signal::unix::{SignalKind, signal},
    sync::mpsc,
    time::{MissedTickBehavior, interval},
};
use uuid::Uuid;
use verification::Check;
use worker_client::Client;

const INTENT: &str = "/var/lib/vpn-controller/intent.json";
const UNAVAILABLE: &str = "controller unavailable";
type Result<T> = std::result::Result<T, &'static str>;
type Sample = Snapshot<Observed>;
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
