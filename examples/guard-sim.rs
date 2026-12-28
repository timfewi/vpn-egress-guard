//! Test-only driver. No system adapter, clock, profile or client configuration.
#![forbid(unsafe_code)]
#[path = "support/packet.rs"]
mod packet;
#[path = "support/path.rs"]
mod path;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, Read},
    process::ExitCode,
};
use vpn_egress_guard::domain::lease;
use vpn_egress_guard::domain::machine::{Decision, Epoch, Machine, State, Ticket};
use vpn_egress_guard::{
    domain::policy::Links,
    enforcement::{readback, render},
    protocol::unique_json,
};

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Input {
    Authorize {
        role: vpn_egress_guard::protocol::control::Role,
        operation: vpn_egress_guard::protocol::control::Operation,
    },
    Status {
        same_boot: bool,
        remaining_ms: u64,
    },
    Worker {
        caller: String,
        session: u64,
        current_session: u64,
        generation: u64,
        current_generation: u64,
        profile: String,
        active_profile: String,
        remaining_ms: u64,
        ttl_ms: u64,
    },
    Packet {
        family: u8,
        actor: packet::Actor,
        destination: packet::Destination,
        granted: bool,
        established: bool,
    },
    Provider(vpn_egress_guard::provider::Facts),
    Trace {
        events: Vec<Event>,
    },
    Lease {
        duration_ms: u64,
        queue_ms: u64,
        budget_ms: u64,
    },
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Event {
    Select,
    Begin,
    Pass,
    Mismatch,
    Late,
    SelectCloseFailed,
    Lock,
    Restart,
    Resume,
    Expire,
}

#[derive(Default)]
struct Recorder {
    closes: Vec<Epoch>,
    submissions: Vec<Ticket>,
}
impl Recorder {
    fn close(&mut self, machine: &mut Machine<()>, epoch: Epoch, success: bool) {
        self.closes.push(epoch);
        machine.confirm_close(epoch, success);
    }
}

fn trace(events: Vec<Event>) -> Result<Vec<State>, ()> {
    if events.len() > 1024 {
        return Err(());
    }
    let mut machine = Machine::with_session(uuid::Uuid::from_u128(1));
    let mut recorder = Recorder::default();
    let initial = machine.epoch();
    recorder.close(&mut machine, initial, true);
    let mut current = None;
    let mut stale = None;
    let mut now = 0;
    let mut states = vec![];
    for event in events {
        if matches!(
            event,
            Event::Select
                | Event::SelectCloseFailed
                | Event::Lock
                | Event::Restart
                | Event::Resume
                | Event::Expire
                | Event::Begin
        ) {
            stale = current.take().or(stale);
        }
        match event {
            Event::Select | Event::SelectCloseFailed => {
                if let Some(close) = machine.select() {
                    recorder.close(&mut machine, close, matches!(event, Event::Select));
                }
            }
            Event::Begin => match machine.begin((), now) {
                Ok(ticket) => current = Some(ticket),
                Err(close) => recorder.close(&mut machine, close, true),
            },
            Event::Pass | Event::Late | Event::Mismatch => {
                let request = if matches!(event, Event::Late) {
                    stale
                } else {
                    current.take()
                };
                if let Some(ticket) = request {
                    stale = Some(ticket);
                    match machine.observe(ticket, &(), !matches!(event, Event::Mismatch), now) {
                        Decision::Ignore => (),
                        Decision::Close(epoch) => recorder.close(&mut machine, epoch, true),
                        Decision::Submit(write) => {
                            recorder.submissions.push(write);
                            if let Err(epoch) = machine.confirm_grant(
                                write,
                                now.checked_add(lease::remaining(write.start_ms, now)),
                                now,
                            ) {
                                recorder.close(&mut machine, epoch, true);
                            }
                        }
                    }
                } else if matches!(event, Event::Mismatch) {
                    let close = machine.lock();
                    recorder.close(&mut machine, close, true);
                }
            }
            Event::Lock | Event::Restart | Event::Resume | Event::Expire => {
                let close = match event {
                    Event::Restart | Event::Resume => {
                        machine.restart(uuid::Uuid::from_u128(u128::from(now) + 2))
                    }
                    Event::Expire => {
                        now = machine.deadline().unwrap_or(now);
                        machine.expire(now).unwrap_or_else(|| machine.lock())
                    }
                    _ => machine.lock(),
                };
                recorder.close(&mut machine, close, true);
            }
        }
        states.push(machine.state(now));
        now += 1;
    }
    Ok(states)
}

fn run(input: Input) -> Result<Value, ()> {
    Ok(match input {
        Input::Authorize { role, operation } => {
            json!(vpn_egress_guard::protocol::control::authorize(
                role, operation
            ))
        }
        Input::Status {
            same_boot,
            remaining_ms,
        } => {
            json!({"state":vpn_egress_guard::protocol::status::evaluate(State::Ready,same_boot,remaining_ms)})
        }
        Input::Worker {
            caller,
            session,
            current_session,
            generation,
            current_generation,
            profile,
            active_profile,
            remaining_ms,
            ttl_ms,
        } => {
            use vpn_egress_guard::enforcement::worker::{Scope, admitted};
            json!(admitted(
                caller == "controller",
                Scope {
                    session,
                    generation,
                    profile
                },
                Scope {
                    session: current_session,
                    generation: current_generation,
                    profile: active_profile
                },
                ttl_ms,
                remaining_ms
            ))
        }
        Input::Packet {
            family,
            actor,
            destination,
            granted,
            established,
        } => json!(packet::decide(
            family,
            actor,
            destination,
            granted,
            established
        )?),
        Input::Provider(facts) => json!(facts.evidence(1, 1, 0).agrees()),
        Input::Lease {
            duration_ms,
            queue_ms,
            budget_ms,
        } => json!(lease::allowance(duration_ms, queue_ms, budget_ms)),
        Input::Trace { events } => json!(trace(events)?),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaseObservation {
    expected_index: u32,
    index_before: u32,
    index_after: u32,
    ttl_ms: u64,
    oldest_ms: u64,
    submitted_ms: u64,
    observed_ms: u64,
}

fn policy_text(bytes: &[u8]) -> Option<String> {
    let mut request = unique_json(bytes).ok()?;
    let fields = request.as_object_mut()?;
    if fields.len() != 2 || !fields.get("links")?.is_object() {
        return None;
    }
    let links: Links = serde_json::from_value(fields.remove("links")?).ok()?;
    render::base(Some(&links)).ok()
}

fn readback_request(bytes: &[u8]) -> Option<bool> {
    let mut request = unique_json(bytes).ok()?;
    let fields = request.as_object_mut()?;
    if !fields.get("links")?.is_object() {
        return None;
    }
    let links: Links = serde_json::from_value(fields.remove("links")?).ok()?;
    let image = serde_json::to_vec(fields.get("image")?).ok()?;
    match fields.get("kind")?.as_str()? {
        "readback" if fields.len() == 2 => Some(readback::closed(&image, Some(&links)).is_ok()),
        "nft_observation" if fields.len() == 5 => {
            let lease = fields.remove("lease")?;
            let listing = fields.get("listing")?.as_str()?.as_bytes();
            let continuity = fields.get("continuity")?.as_bool()?;
            // Offline continuity represents the bracketing read. The live
            // adapter always obtains two separate images itself.
            if lease.is_null() {
                return Some(
                    readback::observe(&image, listing, &image, Some(&links), continuity).is_ok(),
                );
            }
            if !lease.is_object() {
                return None;
            }
            let obs: LeaseObservation = serde_json::from_value(lease).ok()?;
            let identity = readback::Identity {
                expected_index: obs.expected_index,
                index_before: obs.index_before,
                index_after: obs.index_after,
            };
            let elapsed = obs.observed_ms.checked_sub(obs.submitted_ms)?;
            let entry = readback::observe_lease(
                &image, listing, &image, &links, continuity, identity, elapsed,
            )
            .ok()?
            .entry?;
            Some(
                entry
                    .confirmed(
                        obs.expected_index,
                        obs.ttl_ms,
                        obs.oldest_ms,
                        obs.submitted_ms,
                        obs.observed_ms,
                    )
                    .is_some(),
            )
        }
        _ => None,
    }
}

fn main() -> ExitCode {
    let mut bytes = Vec::new();
    const LIMIT: usize = 512 * 1024;
    if io::stdin()
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() > LIMIT
    {
        return ExitCode::FAILURE;
    }
    // The first pass is only for routing. Never use a lossy Value to decide
    // acceptance: reparse original bytes and reject duplicate nested fields.
    if let Ok(request) = serde_json::from_slice::<Value>(&bytes) {
        let verdict = match request["kind"].as_str() {
            Some("policy_text") => {
                let result = policy_text(&bytes)
                    .map(Value::String)
                    .unwrap_or(json!(false));
                println!("{result}");
                return ExitCode::SUCCESS;
            }
            Some("readback" | "nft_observation") => Some(readback_request(&bytes).unwrap_or(false)),
            // No I/O driver or timer, and only the inert replay implementation.
            Some("path_observation") => Some(
                tokio::runtime::Builder::new_current_thread()
                    .build()
                    .is_ok_and(|rt| rt.block_on(path::replay(&bytes)).is_some()),
            ),
            _ => None,
        };
        if let Some(ok) = verdict {
            println!("{ok}");
            return ExitCode::SUCCESS;
        }
    }
    if bytes.len() > 65_536 {
        return ExitCode::FAILURE;
    }
    match serde_json::from_slice(&bytes).map_err(|_| ()).and_then(run) {
        Ok(result) => {
            println!("{result}");
            ExitCode::SUCCESS
        }
        Err(()) => ExitCode::FAILURE,
    }
}
