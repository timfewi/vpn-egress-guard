//! One dispatcher, with a reserved lock slot and cancellable observations.
//! No writer transaction is passed to `read` or polled inside `next`.
use crate::{
    domain::{
        machine::{Epoch, Machine, State},
        profile::Intent,
    },
    platform::status,
    provider::catalog::{self, Action, Exit, Local},
};
use std::{
    future::Future,
    path::Path,
    sync::{Arc, Mutex},
};
use tokio::sync::{mpsc, watch};

const CLOSED: &str = "dispatch interrupted";
type Result<T> = std::result::Result<T, &'static str>;
pub const CAPACITY: usize = 16;

/// Leave a scheduling and inspection allowance inside the recheck target.
/// This never changes the lease or its oldest observation.
pub(super) fn recheck_at(target: u64) -> u64 {
    const INSPECTION_LEAD: u64 = 20;
    target.saturating_sub(INSPECTION_LEAD)
}

/// The absolute periodic deadline prevents postponement by ordinary commands.
pub fn audit_delay(now: u64, periodic: u64, recheck: Option<u64>) -> u64 {
    let wake = recheck.map_or(periodic, |target| periodic.min(recheck_at(target)));
    wake.saturating_sub(now)
}

// A connection opened before or during a lock cannot request a later reopen.
// This also fences handlers still reading a partial frame at the barrier.
struct Barrier {
    generation: Arc<()>,
    locked: watch::Sender<bool>,
}
pub struct Admission<T> {
    barrier: Arc<Mutex<Barrier>>,
    normal: mpsc::Sender<T>,
    urgent: mpsc::Sender<T>,
}
pub struct Gate<T> {
    input: Arc<Admission<T>>,
    generation: Option<Arc<()>>,
}
pub struct Scheduler<T> {
    barrier: Arc<Mutex<Barrier>>,
    normal: mpsc::Receiver<T>,
    urgent: mpsc::Receiver<T>,
}
pub struct Interlock(watch::Receiver<bool>);
pub enum Dispatch<T, U> {
    Lock(T),
    Command(T),
    Changed,
    Audit,
    Completed(U),
}

pub fn inbox<T>() -> (Arc<Admission<T>>, Scheduler<T>, Interlock) {
    let (normal, commands) = mpsc::channel(CAPACITY);
    let (urgent, locks) = mpsc::channel(1);
    let (locked, stop) = watch::channel(false);
    let barrier = Arc::new(Mutex::new(Barrier {
        generation: Arc::new(()),
        locked,
    }));
    (
        Arc::new(Admission {
            barrier: barrier.clone(),
            normal,
            urgent,
        }),
        Scheduler {
            barrier,
            normal: commands,
            urgent: locks,
        },
        Interlock(stop),
    )
}
impl<T> Admission<T> {
    pub fn connection(self: &Arc<Self>) -> Gate<T> {
        let generation = self
            .barrier
            .lock()
            .ok()
            .and_then(|b| (!*b.locked.borrow()).then(|| b.generation.clone()));
        Gate {
            input: self.clone(),
            generation,
        }
    }
}
impl<T> Gate<T> {
    pub fn offer(&self, value: T, lock: bool) -> Result<()> {
        let b = self.input.barrier.lock().map_err(|_| CLOSED)?;
        if *b.locked.borrow()
            || self
                .generation
                .as_ref()
                .is_none_or(|g| !Arc::ptr_eq(g, &b.generation))
        {
            return Err(CLOSED);
        }
        let tx = if lock {
            // Publish invalidation before waking the dispatcher. The slot is
            // reserved until finish_lock, including during physical closure.
            b.locked.send_replace(true);
            &self.input.urgent
        } else {
            &self.input.normal
        };
        tx.try_send(value).map_err(|_| CLOSED)
    }
}
impl<T> Scheduler<T> {
    /// A ready lock wins even over simultaneous topology churn or a completed
    /// probe. Unavailable inputs must terminate the session, not spin.
    pub async fn next<U>(
        &mut self,
        change: impl Future<Output = Result<()>>,
        audit: impl Future<Output = ()>,
        completion: impl Future<Output = U>,
    ) -> Result<Dispatch<T, U>> {
        tokio::select! {
            biased;
            lock=self.urgent.recv()=>Ok(Dispatch::Lock(lock.ok_or(CLOSED)?)),
            changed=change=>{changed?;Ok(Dispatch::Changed)},
            done=completion=>Ok(Dispatch::Completed(done)),
            ()=audit=>Ok(Dispatch::Audit),
            command=self.normal.recv()=>Ok(Dispatch::Command(command.ok_or(CLOSED)?)),
        }
    }
    pub fn finish_lock(&mut self) -> Result<()> {
        let mut b = self.barrier.lock().map_err(|_| CLOSED)?;
        if !*b.locked.borrow() || !self.urgent.is_empty() {
            return Err(CLOSED);
        }
        while self.normal.try_recv().is_ok() {}
        b.generation = Arc::new(());
        b.locked.send_replace(false);
        Ok(())
    }
}
impl Interlock {
    pub fn pending(&self) -> bool {
        *self.0.borrow() || self.0.has_changed().is_err()
    }
    pub async fn read<T>(&self, observation: impl Future<Output = Result<T>>) -> Result<T> {
        let mut signal = self.0.clone();
        tokio::select! {
            biased;
            _=signal.wait_for(|pending|*pending)=>Err(CLOSED),
            result=observation=>result,
        }
    }
    /// Only a confirmed selecting state can start a preference mutation.
    /// Interrupt GETs. Once PATCH starts, let its bounded exchange finish.
    pub async fn preferences(
        &self,
        state: State,
        api: &impl Local,
        intent: &Intent,
        expected: Option<&Exit>,
        current: impl Fn() -> bool,
    ) -> Result<()> {
        if state != State::Selecting || self.pending() || !current() {
            return Err(CLOSED);
        }
        let local = Interruptible { stop: self, api };
        catalog::apply_if(&local, intent, expected, || !self.pending() && current()).await?;
        if self.pending() || !current() {
            return Err(CLOSED);
        }
        Ok(())
    }
}
struct Interruptible<'a, A> {
    stop: &'a Interlock,
    api: &'a A,
}
impl<A: Local> Local for Interruptible<'_, A> {
    fn supports(&self, version: &str) -> bool {
        self.api.supports(version)
    }
    async fn exchange(&self, action: Action) -> Result<Vec<u8>> {
        match action {
            Action::Patch(_) => self.api.exchange(action).await,
            _ => self.stop.read(self.api.exchange(action)).await,
        }
    }
}

/// Invoked only after authenticating the worker's initial closed receipt.
/// Neither an interrupted lock nor an old hint may cause autonomous selection.
pub fn restart<S: Eq>(epoch: Epoch, hint: &Path) -> Result<Machine<S>> {
    let mut machine = Machine::with_session(epoch.session);
    if !machine.confirm_close(epoch, true) {
        return Err(CLOSED);
    }
    status::forget(hint)?;
    Ok(machine)
}
