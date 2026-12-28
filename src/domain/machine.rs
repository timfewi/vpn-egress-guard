//! Pure decision core. Every privileged effect must be acknowledged separately.
use crate::domain::lease;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Unknown,
    Locked,
    Selecting,
    Verifying,
    Ready,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Epoch {
    pub session: Uuid,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    pub epoch: Epoch,
    pub attempt: u64,
    pub start_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Ignore,
    Close(Epoch),
    Submit(Ticket),
}

pub struct Machine<S> {
    epoch: Epoch,
    state: State,
    after_close: Option<State>,
    attempt: u64,
    checking: Option<Ticket>,
    writing: Option<Ticket>,
    snapshot: Option<S>,
    expires: Option<u64>,
}

impl<S: Eq> Machine<S> {
    /// Begin from the unpredictable session supplied by the authenticated
    /// writer. Still requires explicit confirmation of the initial close.
    pub fn with_session(session: Uuid) -> Self {
        Self {
            epoch: Epoch {
                session,
                generation: 0,
            },
            state: State::Unknown,
            after_close: Some(State::Locked),
            attempt: 0,
            checking: None,
            writing: None,
            snapshot: None,
            expires: None,
        }
    }
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }
    pub fn deadline(&self) -> Option<u64> {
        self.expires
    }
    pub fn state(&self, now: u64) -> State {
        if self.expired(now) {
            State::Unknown
        } else {
            self.state
        }
    }
    fn expired(&self, now: u64) -> bool {
        self.expires.is_some_and(|end| now >= end)
    }
    pub fn expire(&mut self, now: u64) -> Option<Epoch> {
        self.expired(now).then(|| self.lock())
    }

    /// Includes resume. Old process session and all its messages are obsolete.
    pub fn restart(&mut self, session: Uuid) -> Epoch {
        let session = if session == self.epoch.session {
            Uuid::nil()
        } else {
            session
        };
        *self = Self::with_session(session);
        self.epoch
    }

    fn invalidate(&mut self, after: State) -> Epoch {
        let Some(generation) = self.epoch.generation.checked_add(1) else {
            // No generation wrap. A nil epoch cannot be acknowledged.
            return self.restart(Uuid::nil());
        };
        self.epoch.generation = generation;
        self.state = State::Unknown;
        self.after_close = Some(after);
        self.attempt = 0;
        self.checking = None;
        self.writing = None;
        self.expires = None;
        self.snapshot = None;
        self.epoch
    }

    /// Lock, failed verification, logout, event loss, or a path change.
    pub fn lock(&mut self) -> Epoch {
        self.invalidate(State::Locked)
    }

    /// Only a confirmed close can subsequently enter Selecting. This operation
    /// never mutates the selected peer, even on an already locked machine.
    pub fn select(&mut self) -> Option<Epoch> {
        (self.state != State::Unknown).then(|| self.invalidate(State::Selecting))
    }

    pub fn confirm_close(&mut self, epoch: Epoch, acknowledged: bool) -> bool {
        if epoch.session.is_nil() || epoch != self.epoch {
            return false;
        }
        let Some(next) = self.after_close.take() else {
            return false;
        };
        if !acknowledged {
            return false;
        }
        self.state = next;
        true
    }

    /// A newer read may supersede a read, never an in-flight write. Changed
    /// paths require a closed generation, including for automatic selection.
    pub fn begin(&mut self, snapshot: S, start_ms: u64) -> Result<Ticket, Epoch> {
        if matches!(self.state, State::Unknown | State::Locked)
            || self.expired(start_ms)
            || self.writing.is_some()
            || self.snapshot.as_ref().is_some_and(|s| *s != snapshot)
        {
            return Err(self.lock());
        }
        let Some(attempt) = self.attempt.checked_add(1) else {
            return Err(self.lock());
        };
        self.attempt = attempt;
        let ticket = Ticket {
            epoch: self.epoch,
            attempt,
            start_ms,
        };
        self.checking = Some(ticket);
        self.snapshot = Some(snapshot);
        if self.expires.is_none() {
            self.state = State::Verifying;
        }
        Ok(ticket)
    }

    pub fn observe(&mut self, ticket: Ticket, after: &S, approved: bool, now: u64) -> Decision {
        if self.checking != Some(ticket) {
            return Decision::Ignore;
        }
        self.checking = None;
        if !approved
            || self.snapshot.as_ref() != Some(after)
            || self.expired(now)
            || lease::remaining(ticket.start_ms, now) == 0
        {
            return Decision::Close(self.lock());
        }
        self.writing = Some(ticket);
        Decision::Submit(ticket)
    }

    /// Unlike obsolete observations a late write can have changed the kernel.
    /// A lost acknowledgement and a stale completion both demand reconciliation.
    pub fn confirm_grant(
        &mut self,
        ticket: Ticket,
        until: Option<u64>,
        now: u64,
    ) -> Result<(), Epoch> {
        let Some(end) = until else {
            return Err(self.lock());
        };
        if self.writing != Some(ticket)
            || self.expired(now)
            || now < ticket.start_ms
            || end <= now
            || lease::deadline(ticket.start_ms).is_none_or(|limit| end > limit)
        {
            return Err(self.lock());
        }
        self.writing = None;
        self.expires = Some(end);
        self.state = State::Ready;
        Ok(())
    }
}
