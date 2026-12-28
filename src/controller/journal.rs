//! The operator's view of recent rounds. The controller writes it and never
//! reads it back for a decision.
use crate::domain::{
    diagnosis::{Checks, Outcome, Reason},
    profile::Intent,
};

#[derive(Default)]
pub struct Journal {
    intent: Option<Intent>,
    exit: Option<String>,
    round: Option<(Checks, u64)>,
    reason: Option<Reason>,
}
impl Journal {
    pub fn held() -> Self {
        Self {
            reason: Some(Reason::Held),
            ..Self::default()
        }
    }
    /// Results for another target say nothing about this one.
    pub fn aim(&mut self, intent: &Intent) {
        if self.intent.as_ref() != Some(intent) {
            *self = Self {
                intent: Some(intent.clone()),
                ..Self::default()
            };
        }
    }
    pub fn sampled(&mut self, relay: &str) {
        self.exit = Some(relay.into());
    }
    pub fn passed(&mut self, checks: Checks, now: u64) {
        self.round = Some((checks, now));
        self.reason = None;
    }
    pub fn failed(&mut self, checks: Checks, now: u64) {
        self.round = Some((checks, now));
        self.reason = Some(checks.failure().map_or(Reason::Incomplete, Reason::Failed));
    }
    /// The exit could not be selected, so no other check ran.
    pub fn unavailable(&mut self, now: u64) {
        self.failed(
            Checks {
                exit: Outcome::Failed,
                ..Checks::default()
            },
            now,
        );
    }
    pub fn closed(&mut self, reason: Reason) {
        self.reason = Some(reason);
    }
    /// A route change also ends the worker's session or an attempt. Name the
    /// cause instead of the effect, but keep the result of a finished check.
    pub fn changed(&mut self) {
        if matches!(
            self.reason,
            Some(Reason::Enforcement | Reason::Incomplete) | None
        ) {
            self.reason = Some(Reason::NetworkChanged);
        }
    }
    pub fn exit(&self) -> Option<&str> {
        self.exit.as_deref()
    }
    pub fn round(&self) -> Option<(Checks, u64)> {
        self.round
    }
    pub fn reason(&self) -> Option<Reason> {
        self.reason
    }
}
