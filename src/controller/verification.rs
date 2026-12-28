//! Probe lifecycle. Only read-only verification can be aborted.
use crate::{
    controller::{Controller, INTENT, Result, Sample, UNAVAILABLE, commands::Call},
    domain::{
        lease,
        machine::{Decision, Ticket},
    },
    platform::{clock::boottime, status},
    protocol::{
        control::{Code, Operation, Response},
        worker::{FAILED, Proof},
    },
    provider::{self, Facts, local::SystemApi, probe::Https},
};
use std::path::Path;
use tokio::task::JoinHandle;
use uuid::Uuid;
pub(super) struct Check {
    pub(super) task: JoinHandle<Result<(Sample, Facts)>>,
    pub(super) proof: Proof,
    pub(super) events: Uuid,
    pub(super) call: Option<Call>,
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
    pub(super) async fn finish(&mut self, result: Result<(Sample, Facts)>) -> Result<()> {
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
}
