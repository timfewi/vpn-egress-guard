//! The writer owns one authenticated connection, one epoch and at most one
//! pending attempt. Neither clients nor the server may cancel a started write.
use crate::{
    domain::{
        identity::{Observed, Stamp},
        lease,
        machine::Epoch,
    },
    protocol::worker::{FAILED, Proof, Receipt, Request},
};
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Change {
    Close,
    Install { index: u32, ttl_ms: u64 },
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entry {
    pub index: u32,
    pub ttl_ms: u64,
    pub remaining_ms: u64,
    pub rounding_ms: u64,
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
    fn inspect(&mut self) -> impl Future<Output = Result<Option<Entry>, &'static str>>;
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
#[derive(Clone, Copy)]
struct Active {
    check: Prepared,
    until: u64,
    ttl: u64,
}

pub struct Writer {
    epoch: Epoch,
    confirmed: bool,
    last: u64,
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
            pending: None,
            active: None,
        };
        writer.close(backend).await?;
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
        if backend.write(Change::Close).await?.is_some() {
            return Err(FAILED);
        }
        self.confirmed = true;
        self.last = 0;
        Ok(())
    }
    fn current(&self, backend: &impl Backend, check: Prepared) -> Result<(), &'static str> {
        if !backend.live()
            || check.proof.ticket.epoch != self.epoch
            || !backend.resolver_matches(&check.proof.path)
            || backend.profile()? != check.proof.profile
            || backend.events()? != check.events
            || self.active.is_some_and(|a| backend.now() >= a.until)
        {
            return Err(FAILED);
        }
        Ok(())
    }
    async fn audit(&self, backend: &mut impl Backend) -> Result<(), &'static str> {
        if !self.confirmed || !backend.live() {
            return Err(FAILED);
        }
        let view = backend.inspect().await?;
        match (self.active, view) {
            (None, None) => (),
            (Some(active), Some(entry))
                if entry.index == active.check.proof.path.index
                    && entry.remaining_ms > 0
                    && entry.ttl_ms == active.ttl =>
            {
                self.current(backend, active.check)?;
                let latest = backend
                    .now()
                    .checked_add(entry.remaining_ms)
                    .and_then(|v| v.checked_add(entry.rounding_ms))
                    .ok_or(FAILED)?;
                if latest < active.until
                    || latest > lease::deadline(active.check.proof.ticket.start_ms).ok_or(FAILED)?
                {
                    return Err(FAILED);
                }
            }
            _ => return Err(FAILED),
        }
        if let Some(pending) = self.pending {
            self.current(backend, pending)?;
        }
        if !backend.live() {
            return Err(FAILED);
        }
        Ok(())
    }
    pub async fn handle(
        &mut self,
        backend: &mut impl Backend,
        request: Request,
    ) -> Result<Receipt, &'static str> {
        let result = self.dispatch(backend, request).await;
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
            self.close(backend).await?;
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
                    || lease::remaining(ticket.start_ms, backend.now()) == 0
                {
                    return Err(FAILED);
                }
                let observed = backend.path().await?;
                let check = Prepared {
                    proof,
                    events: observed.events,
                };
                self.current(backend, check)?;
                if observed.path != proof.path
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
                let submitted = backend.now();
                let maximum = lease::remaining(ticket.start_ms, submitted);
                if !admitted(backend.live(), proposed, loaded, ttl_ms, maximum)
                    || !ttl_ms.is_multiple_of(1000)
                {
                    return Err(FAILED);
                }
                let entry = backend
                    .write(Change::Install {
                        index: proof.path.index,
                        ttl_ms,
                    })
                    .await?
                    .ok_or(FAILED)?;
                self.current(backend, check)?;
                if entry.index != proof.path.index || entry.ttl_ms != ttl_ms {
                    return Err(FAILED);
                }
                let until = lease::acknowledged(
                    ticket.start_ms,
                    submitted,
                    backend.now(),
                    ttl_ms,
                    entry.remaining_ms,
                    entry.rounding_ms,
                )
                .ok_or(FAILED)?;
                self.active = Some(Active {
                    check,
                    until,
                    ttl: ttl_ms,
                });
                Ok(Receipt::Installed { ticket, until })
            }
            _ => Err(FAILED),
        }
    }
}
