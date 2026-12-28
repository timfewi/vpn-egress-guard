//! Probe lifecycle. Only read-only verification can be aborted.
use crate::{
    controller::{Controller, Result, Sample, UNAVAILABLE, commands::Call},
    domain::{
        lease,
        machine::{Decision, Ticket},
    },
    platform::clock::boottime,
    protocol::{
        control::{Code, Response},
        worker::{FAILED, Proof},
    },
    provider::{self, Facts, local::SystemApi, probe::Https, trace::Trace},
};
use std::sync::Arc;
use tokio::task::JoinHandle;
use uuid::Uuid;
pub(super) struct Check {
    pub(super) task: JoinHandle<Result<(Sample, Facts)>>,
    pub(super) proof: Proof,
    pub(super) events: Uuid,
    pub(super) call: Option<Call>,
    trace: Arc<Trace>,
}
impl Drop for Check {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Controller {
    pub(super) async fn begin(&mut self, mut call: Option<Call>) -> Result<()> {
        if self.pending.is_some() {
            return Err(UNAVAILABLE);
        }
        let start = boottime();
        let trace = Arc::new(Trace::default());
        let result = async {
            if self.interlock.pending()
                || !self.current()
                || call.as_ref().is_some_and(|c| !c.current())
            {
                return Err(UNAVAILABLE);
            }
            let intent = self.intent.clone().ok_or(UNAVAILABLE)?;
            let monitor = self.monitor.clone();
            let before = self
                .interlock
                .read(provider::snapshot(&SystemApi, &*monitor, &intent, &trace))
                .await?;
            self.journal.sampled(&before.selected.exit.relay);
            if self.interlock.pending()
                || !self.current()
                || self
                    .selected
                    .as_ref()
                    .is_some_and(|expected| expected != &before.selected.exit)
            {
                return Err(UNAVAILABLE);
            }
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
            if self.interlock.pending() || !self.current() || monitor.stamp()? != before.path.events
            {
                return Err(UNAVAILABLE);
            }
            let events = before.path.events;
            let progress = trace.clone();
            let task = tokio::spawn(async move {
                let web = Https {
                    v4: before.path.path.v4,
                    v6: before.path.path.v6,
                };
                provider::inspect(&SystemApi, &*monitor, &intent, &web, &before, &progress).await
            });
            self.pending = Some(Check {
                proof,
                events,
                task,
                call: call.take(),
                trace: trace.clone(),
            });
            self.next = start.checked_add(lease::INTERVAL).ok_or(UNAVAILABLE)?;
            Ok(())
        }
        .await;
        if result.is_err() {
            self.journal.failed(trace.checks(), boottime());
            self.recover().await?;
            if let Some(call) = call {
                call.refuse(Code::VerificationFailed);
            }
        }
        Ok(())
    }
    pub(super) async fn finish(&mut self, result: Result<(Sample, Facts)>) -> Result<()> {
        let mut pending = self.pending.take().ok_or(FAILED)?;
        let call = pending.call.take();
        let proof = pending.proof;
        let mut checks = pending.trace.checks();
        let Ticket {
            epoch, start_ms, ..
        } = proof.ticket;
        let result = async {
            let (after, facts) = result?;
            let now = boottime();
            let evidence = facts.evidence(
                self.machine.epoch().generation,
                epoch.generation,
                now.checked_sub(start_ms).ok_or(FAILED)?,
            );
            checks.refute(&evidence);
            let valid = evidence.agrees()
                && !self.interlock.pending()
                && self.current()
                && self.monitor.stamp()? == after.path.events
                && call.as_ref().is_none_or(Call::current);
            if self.machine.observe(proof.ticket, &after, valid, now)
                != Decision::Submit(proof.ticket)
            {
                return Err(FAILED);
            }
            let until = self.writer.submit(proof).await?;
            if self.interlock.pending()
                || !self.current()
                || self.monitor.stamp()? != after.path.events
                || call.as_ref().is_some_and(|c| !c.current())
            {
                return Err(FAILED);
            }
            self.machine
                .confirm_grant(proof.ticket, Some(until), boottime())
                .map_err(|_| FAILED)?;
            if self.interlock.pending()
                || !self.current()
                || self.monitor.stamp()? != after.path.events
                || self.machine.deadline().is_none_or(|end| boottime() >= end)
                || call.as_ref().is_some_and(|c| !c.current())
            {
                return Err(FAILED);
            }
            self.publish()?;
            if self.interlock.pending()
                || call.as_ref().is_some_and(|c| !c.current())
                || self.machine.deadline().is_none_or(|end| boottime() >= end)
            {
                return Err(FAILED);
            }
            Ok(())
        }
        .await;
        if result.is_err() {
            if let Some(goal) = &mut self.goal {
                goal.reject();
            }
            self.journal.failed(checks, boottime());
            self.recover().await?;
            if let Some(call) = call {
                call.refuse(Code::VerificationFailed);
            }
            return Ok(());
        }
        if let Some(goal) = &mut self.goal {
            goal.verified();
        }
        self.journal.passed(checks, boottime());
        if let Some(call) = call {
            call.answer(Response::Ok {});
        }
        Ok(())
    }
}
