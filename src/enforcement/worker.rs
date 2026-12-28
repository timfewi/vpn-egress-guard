//! The writer owns one authenticated connection, one epoch and at most one
//! pending attempt. Neither clients nor the server may cancel a started write.
mod budget;
use crate::{
    domain::{
        identity::{Observed, Stamp},
        lease,
        machine::Epoch,
    },
    protocol::worker::{FAILED, Proof, Receipt, Request},
};
pub use budget::Budget;
use std::sync::atomic::{AtomicBool, Ordering};
use uuid::Uuid;

/// A lost or cancelled helper future leaves the entire process fenced,
/// including every recovery path. Never race an unreaped mutation.
#[derive(Default)]
pub struct Fence(AtomicBool);
impl Fence {
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }
    pub fn enter(&self) -> Result<Flight<'_>, &'static str> {
        self.0
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| FAILED)?;
        Ok(Flight(self))
    }
}
#[must_use]
pub struct Flight<'a>(&'a Fence);
impl Flight<'_> {
    pub fn reaped(self) {
        self.0.0.store(false, Ordering::Release);
    }
}
/// Shared admission predicate, after transport authentication. The live path
/// additionally requires a prepared attempt and independent path observations.
pub struct Scope<S, P> {
    pub session: S,
    pub generation: u64,
    pub profile: P,
}
pub fn admitted<S: Eq, P: Eq>(
    controller: bool,
    request: Scope<S, P>,
    current: Scope<S, P>,
    ttl: u64,
    remaining: u64,
) -> bool {
    controller
        && request.session == current.session
        && request.generation == current.generation
        && request.profile == current.profile
        && ttl > 0
        && ttl <= remaining
        && ttl <= lease::WINDOW
}

/// Prepared locally. Never accepted as a controller assertion.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Binding {
    pub gateway: std::net::Ipv4Addr,
    pub index: u32,
    pub events: Uuid,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Change {
    Close,
    Install { binding: Binding, ttl_ms: u64 },
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entry {
    pub index: u32,
    pub ttl_ms: u64,
    pub remaining_ms: u64,
    pub rounding_ms: u64,
}

impl Entry {
    fn latest(self, now: u64) -> Option<u64> {
        now.checked_add(self.remaining_ms)?
            .checked_add(self.rounding_ms)
    }

    /// Validate the observed effect, not just the requested duration. Even
    /// allowing for rounding, a partial timer cannot be the submitted grant.
    pub fn confirmed(
        self,
        index: u32,
        ttl: u64,
        oldest: u64,
        submitted: u64,
        observed: u64,
    ) -> Option<u64> {
        if self.index != index
            || !(2..=i32::MAX as u32).contains(&index)
            || self.ttl_ms != ttl
            || !ttl.is_multiple_of(1000)
            || self.remaining_ms > ttl
            || self.latest(observed)? < submitted.checked_add(ttl)?
        {
            return None;
        }
        lease::acknowledged(
            oldest,
            submitted,
            observed,
            ttl,
            self.remaining_ms,
            self.rounding_ms,
        )
    }
}

/// No public backend accepts policy text. Linux constructs its own transactions
/// and samples elapsed time, policy, routes and kernel readback locally.
pub trait Backend {
    fn resolver_matches(&self, path: &crate::domain::identity::Path) -> bool;
    fn live(&self) -> bool;
    fn now(&self) -> u64;
    fn profile(&self) -> Result<Stamp, &'static str>;
    fn events(&self) -> Result<Uuid, &'static str>;
    fn path(&self) -> impl Future<Output = Result<Observed, &'static str>>;
    fn inspect(
        &mut self,
        expected: Option<Binding>,
    ) -> impl Future<Output = Result<Option<Entry>, &'static str>>;
    fn write(
        &mut self,
        change: Change,
    ) -> impl Future<Output = Result<Option<Entry>, &'static str>>;
}

#[derive(Clone, Copy)]
struct Prepared {
    proof: Proof,
    events: Uuid,
}
impl Prepared {
    fn binding(self) -> Binding {
        Binding {
            gateway: self.proof.path.gateway4,
            index: self.proof.path.index,
            events: self.events,
        }
    }
}
#[derive(Clone, Copy)]
struct Active {
    check: Prepared,
    until: u64,
    entry: Entry,
    earliest: u64,
    latest: u64,
}

pub struct Writer {
    epoch: Epoch,
    confirmed: bool,
    last: u64,
    last_ms: u64,
    pending: Option<Prepared>,
    active: Option<Active>,
}
impl Writer {
    pub async fn start(backend: &mut impl Backend) -> Result<Self, &'static str> {
        let mut writer = Self {
            epoch: Epoch {
                session: Uuid::new_v4(),
                generation: 0,
            },
            confirmed: false,
            last: 0,
            last_ms: backend.now(),
            pending: None,
            active: None,
        };
        writer.close(backend).await?;
        if !backend.live() {
            return Err(FAILED);
        }
        Ok(writer)
    }
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }
    pub fn guarding(&self) -> bool {
        self.pending.is_some() || self.active.is_some()
    }

    /// Failure poisons this session. A later successful physical close on loss
    /// cannot authorize more grants for a disconnected or rejected caller.
    pub async fn retire(&mut self, backend: &mut impl Backend) -> Result<(), &'static str> {
        let result = self.close(backend).await;
        self.confirmed = false;
        result
    }
    async fn close(&mut self, backend: &mut impl Backend) -> Result<(), &'static str> {
        self.pending = None;
        self.active = None;
        self.confirmed = false;
        // Even a disconnected peer or regressed clock must not suppress a
        // physical close. Never turn its late result into an acknowledgement.
        let start = backend.now();
        let previous = self.last_ms;
        if backend.write(Change::Close).await?.is_some()
            || start < previous
            || self
                .time(backend)?
                .checked_sub(start)
                .is_none_or(|ms| ms >= lease::WRITE_BUDGET)
        {
            return Err(FAILED);
        }
        self.confirmed = true;
        self.last = 0;
        Ok(())
    }
    fn time(&mut self, backend: &impl Backend) -> Result<u64, &'static str> {
        let now = backend.now();
        if now < self.last_ms {
            return Err(FAILED);
        }
        self.last_ms = now;
        Ok(now)
    }
    fn current(&mut self, backend: &impl Backend, check: Prepared) -> Result<(), &'static str> {
        if !backend.live()
            || check.events.is_nil()
            || !(2..=i32::MAX as u32).contains(&check.proof.path.index)
            || check.proof.ticket.epoch != self.epoch
            || !backend.resolver_matches(&check.proof.path)
            || backend.profile()? != check.proof.profile
            || backend.events()? != check.events
            || !backend.live()
        {
            return Err(FAILED);
        }
        let now = self.time(backend)?;
        if self.active.is_some_and(|a| now >= a.until) {
            return Err(FAILED);
        }
        Ok(())
    }
    async fn audit(&mut self, backend: &mut impl Backend) -> Result<(), &'static str> {
        if !self.confirmed || !backend.live() {
            return Err(FAILED);
        }
        let start = self.time(backend)?;
        if let Some(active) = self.active {
            self.current(backend, active.check)?;
        }
        let view = backend
            .inspect(self.active.map(|a| a.check.binding()))
            .await?;
        let now = self.time(backend)?;
        if now - start >= lease::WRITE_BUDGET {
            return Err(FAILED);
        }
        match (self.active, view) {
            (None, None) => (),
            (Some(mut active), Some(entry))
                if entry.index == active.check.proof.path.index
                    && entry.remaining_ms > 0
                    && entry.remaining_ms <= active.entry.remaining_ms
                    && entry.rounding_ms == active.entry.rounding_ms
                    && entry.ttl_ms == active.entry.ttl_ms =>
            {
                self.current(backend, active.check)?;
                let latest = entry.latest(now).ok_or(FAILED)?;
                let earliest = start
                    .checked_add(entry.remaining_ms)
                    .ok_or(FAILED)?
                    .saturating_sub(entry.rounding_ms);
                // Every audit must still describe the same possible expiry.
                // Never move the original conservative status deadline.
                active.earliest = active.earliest.max(earliest);
                active.latest = active.latest.min(latest);
                if active.latest < active.earliest
                    || latest > lease::deadline(active.check.proof.ticket.start_ms).ok_or(FAILED)?
                {
                    return Err(FAILED);
                }
                active.entry = entry;
                self.active = Some(active);
            }
            _ => return Err(FAILED),
        }
        if let Some(pending) = self.pending {
            self.current(backend, pending)?;
        }
        let end = self.time(backend)?;
        if !backend.live()
            || end - start >= lease::WRITE_BUDGET
            || self.active.is_some_and(|a| end >= a.until)
            || self
                .pending
                .is_some_and(|p| lease::remaining(p.proof.ticket.start_ms, end) == 0)
        {
            return Err(FAILED);
        }
        Ok(())
    }
    pub async fn handle(
        &mut self,
        backend: &mut impl Backend,
        request: Request,
    ) -> Result<Receipt, &'static str> {
        let result = self.dispatch(backend, request).await.and_then(|receipt| {
            if !backend.live() || !receipt.current_for(request, self.time(backend)?) {
                return Err(FAILED);
            }
            Ok(receipt)
        });
        if result.is_err() {
            self.retire(backend).await?;
        }
        result
    }
    async fn dispatch(
        &mut self,
        backend: &mut impl Backend,
        request: Request,
    ) -> Result<Receipt, &'static str> {
        if !self.confirmed || !backend.live() {
            return Err(FAILED);
        }
        if let Request::Close { epoch } = request {
            if self.epoch.session != epoch.session || epoch.generation <= self.epoch.generation {
                return Err(FAILED);
            }
            let start = self.time(backend)?;
            self.close(backend).await?;
            if !backend.live() || self.time(backend)? - start >= lease::WRITE_BUDGET {
                return Err(FAILED);
            }
            self.epoch = epoch;
            return Ok(Receipt::Closed { epoch });
        }
        self.audit(backend).await?;
        match request {
            Request::Inspect { epoch } if epoch == self.epoch => Ok(Receipt::Status {
                epoch,
                until: self.active.map(|a| a.until),
            }),
            Request::Prepare { proof } => {
                let ticket = proof.ticket;
                if ticket.epoch != self.epoch
                    || ticket.attempt <= self.last
                    || lease::remaining(ticket.start_ms, self.time(backend)?) == 0
                {
                    return Err(FAILED);
                }
                let observed = backend.path().await?;
                let check = Prepared {
                    proof,
                    events: observed.events,
                };
                self.current(backend, check)?;
                if lease::remaining(ticket.start_ms, self.time(backend)?) == 0
                    || observed.path != proof.path
                    || self.active.is_some_and(|a| {
                        a.check.proof.path != proof.path
                            || a.check.proof.profile != proof.profile
                            || a.check.events != check.events
                    })
                {
                    return Err(FAILED);
                }
                self.last = ticket.attempt;
                self.pending = Some(check);
                Ok(Receipt::Prepared { ticket })
            }
            Request::Submit { proof, ttl_ms } => {
                let check = self.pending.take().ok_or(FAILED)?;
                if proof != check.proof || proof.ticket.attempt != self.last {
                    return Err(FAILED);
                }
                let sample = backend.path().await?;
                self.current(backend, check)?;
                if sample.path != proof.path || sample.events != check.events {
                    return Err(FAILED);
                }
                let ticket = proof.ticket;
                let proposed = Scope {
                    session: ticket.epoch.session,
                    generation: ticket.epoch.generation,
                    profile: proof.profile,
                };
                let loaded = Scope {
                    session: self.epoch.session,
                    generation: self.epoch.generation,
                    profile: backend.profile()?,
                };
                let submitted = self.time(backend)?;
                let maximum = lease::remaining(ticket.start_ms, submitted);
                if self.active.is_some_and(|a| submitted >= a.until)
                    || !admitted(backend.live(), proposed, loaded, ttl_ms, maximum)
                    || !ttl_ms.is_multiple_of(1000)
                {
                    return Err(FAILED);
                }
                let entry = backend
                    .write(Change::Install {
                        binding: check.binding(),
                        ttl_ms,
                    })
                    .await?
                    .ok_or(FAILED)?;
                self.current(backend, check)?;
                let observed = self.time(backend)?;
                if self.active.is_some_and(|a| observed >= a.until) {
                    return Err(FAILED);
                }
                let until = entry
                    .confirmed(
                        proof.path.index,
                        ttl_ms,
                        ticket.start_ms,
                        submitted,
                        observed,
                    )
                    .ok_or(FAILED)?;
                self.active = Some(Active {
                    check,
                    until,
                    entry,
                    earliest: submitted.checked_add(ttl_ms).ok_or(FAILED)?,
                    latest: entry.latest(observed).ok_or(FAILED)?,
                });
                Ok(Receipt::Installed { ticket, until })
            }
            _ => Err(FAILED),
        }
    }
}
