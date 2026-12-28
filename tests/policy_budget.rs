//! Inject time and inert kernel samples. No command, device or real clock.
#[path = "support/nft.rs"]
mod nft;
#[path = "support/scale.rs"]
mod scale;

use serde_json::{json, to_vec};
use uuid::Uuid;
use vpn_egress_guard::{
    domain::{
        identity::{Observed, Path, Stamp},
        lease,
        machine::{Epoch, Ticket},
        policy::DNS4,
    },
    enforcement::{
        readback::{Identity, View, observe, observe_lease},
        worker::{Backend, Binding, Budget, Change, Entry, Fence, Writer},
    },
    protocol::worker::{FAILED, Proof, Receipt, Request},
};

fn at(ms: u64) -> (u64, u64) {
    (ms + 100, ms)
}

#[test]
fn helper_completion_is_strict_even_on_a_late_poll() {
    for mutation in [false, true] {
        let count = if mutation { 4 } else { 3 };
        let mut batch = Budget::new(at(0), mutation);
        assert!(batch.check(at(0)).is_err());
        for n in 0..count {
            assert_eq!(batch.begin(at(n * 149)), Ok(150));
            assert!(batch.begin(at(n * 149)).is_err());
            batch.complete(at((n + 1) * 149)).unwrap();
        }
        assert!(batch.begin(at(597)).is_err());
        assert_eq!(batch.check(at(1999)), Ok(1999));
        assert!(batch.check(at(2000)).is_err());
        for late in 0..count {
            let mut batch = Budget::new(at(0), mutation);
            for i in 0..late {
                batch.begin(at(i)).unwrap();
                batch.complete(at(i + 1)).unwrap();
            }
            batch.begin(at(late)).unwrap();
            assert!(batch.complete(at(late + 150)).is_err());
            assert!(batch.check(at(late + 151)).is_err());
        }
    }
}

#[test]
fn gaps_reduce_the_next_call_and_neither_clock_can_rebase() {
    for (mutation, stop) in [(false, 450), (true, 600)] {
        let mut batch = Budget::new(at(0), mutation);
        if mutation {
            batch.begin(at(0)).unwrap();
            batch.complete(at(50)).unwrap();
        }
        // Include queue gaps even though no child ran during them.
        for t in [stop - 240, stop - 150] {
            batch.begin(at(t)).unwrap();
            batch.complete(at(t + 50)).unwrap();
        }
        assert_eq!(batch.begin(at(stop - 23)), Ok(23));
        assert!(batch.complete(at(stop)).is_err());
        let mut skipped = Budget::new(at(0), mutation);
        assert!(skipped.begin(at(stop)).is_err());
    }
    let mut reads = Budget::new(at(0), true);
    reads.begin(at(0)).unwrap();
    reads.complete(at(10)).unwrap();
    reads.begin(at(20)).unwrap();
    reads.complete(at(30)).unwrap();
    assert!(reads.begin(at(470)).is_err()); // 450 after first read, before 600
    for bad in [(119, 21), (121, 19), (221, 20), (120, 121)] {
        let mut batch = Budget::new(at(0), false);
        batch.begin(at(20)).unwrap();
        assert!(batch.complete(bad).is_err());
    }
    let mut batch = Budget::new(at(0), true);
    batch.begin(at(0)).unwrap();
    batch.complete((190, 20)).unwrap();
    assert!(batch.begin((231, 30)).is_err()); // total skew 101 despite small increments
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum Fault {
    #[default]
    None,
    LostPeer,
    Recreated,
    InvalidKey,
    ChangedBase,
    Expired,
    Timeout,
    Unreaped,
    LateClose,
    LostClose,
}

struct Kernel {
    now: u64,
    events: Uuid,
    connected: bool,
    fence: Fence,
    fault: Fault,
    open: bool,
    writes: Vec<Change>,
    installed: Option<View>,
    endpoints: usize,
}

impl Kernel {
    fn new() -> Self {
        Self {
            now: 100,
            events: Uuid::from_u128(77),
            connected: true,
            fence: Fence::new(),
            fault: Fault::None,
            open: false,
            writes: vec![],
            installed: None,
            endpoints: 2,
        }
    }

    fn observed(&self, active: bool) -> Result<View, &'static str> {
        let (links, mut first, mut text) = scale::scaled(self.endpoints);
        if self.fault == Fault::ChangedBase && active {
            // Self-consistent across the bracket, but not the installed baseline.
            let handle = &mut nft::named(&mut first, "chain", "recovery_observe")["handle"];
            text = text.replace(&format!("handle {handle}\n"), "handle 9999\n");
            *handle = json!(9999);
        }
        if active {
            let expires = if self.fault == Fault::Expired { 0 } else { 6 };
            nft::named(&mut first, "set", "lease")["elem"] =
                json!([{"elem":{"val":"tailscale0","timeout":7,"expires":expires}}]);
            text = text.replace(
                "flags timeout",
                &format!(
                    "flags timeout\n elements = {{ \"tailscale0\" timeout 7s expires {expires}s }}"
                ),
            );
        }
        let mut last = first.clone();
        // A live listener can immediately repopulate even a freshly reset table.
        let expiry = if active && self.fault == Fault::InvalidKey {
            3
        } else {
            0
        };
        nft::named(&mut last, "set", "recovery4")["elem"] =
            json!([{"elem":{"val":{"concat":["100.72.4.4",45123,17]},"expires":expiry}}]);
        let (a, b) = (to_vec(&first).unwrap(), to_vec(&last).unwrap());
        if active {
            observe_lease(
                &a,
                text.as_bytes(),
                &b,
                &links,
                true,
                Identity {
                    expected_index: 7,
                    index_before: 7,
                    index_after: 7,
                },
                80,
            )
        } else {
            observe(&a, text.as_bytes(), &b, Some(&links), true)
        }
    }
}

impl Backend for Kernel {
    fn live(&self) -> bool {
        self.connected
    }
    fn now(&self) -> u64 {
        self.now
    }
    fn resolver_matches(&self, path: &Path) -> bool {
        path.resolver_stamp == self.profile().unwrap()
    }
    fn profile(&self) -> Result<Stamp, &'static str> {
        Ok(serde_json::from_value(
            json!({"device":1,"inode":4,"length":32,"change":[1,2],"modified":[3,4]}),
        )
        .unwrap())
    }
    fn events(&self) -> Result<Uuid, &'static str> {
        Ok(self.events)
    }
    async fn path(&self) -> Result<Observed, &'static str> {
        Ok(Observed {
            events: self.events,
            path: Path {
                index: 7,
                uplink: 3,
                resolver_stamp: self.profile()?,
                resolver: DNS4.into(),
                v4: "100.72.4.4".parse().unwrap(),
                v6: "fd7a:115c:a1e0::44".parse().unwrap(),
                gateway4: "192.0.2.1".parse().unwrap(),
                gateway6: "fe80::17".parse().unwrap(),
            },
        })
    }
    async fn inspect(&mut self, expected: Option<Binding>) -> Result<Option<Entry>, &'static str> {
        if expected.is_some() != self.open {
            return Err(FAILED);
        }
        let view = self.observed(self.open)?;
        if !self
            .installed
            .as_ref()
            .is_some_and(|baseline| baseline.same_base(&view))
        {
            return Err(FAILED);
        }
        Ok(view.entry)
    }
    async fn write(&mut self, change: Change) -> Result<Option<Entry>, &'static str> {
        let flight = self.fence.enter()?;
        self.writes.push(change);
        assert!(self.fence.enter().is_err());
        self.now += 80;
        match change {
            Change::Close => {
                self.installed = None;
                self.open = false;
                flight.reaped();
                if self.fault == Fault::LateClose {
                    self.now += lease::WRITE_BUDGET - 80;
                }
                if self.fault == Fault::LostClose {
                    self.connected = false;
                }
                self.installed = Some(self.observed(false)?);
                Ok(None)
            }
            Change::Install { binding, ttl_ms } => {
                assert_eq!(
                    (binding.index, binding.events, ttl_ms),
                    (7, self.events, 7000)
                );
                self.open = true;
                if self.fault == Fault::Unreaped {
                    return Err(FAILED);
                }
                flight.reaped();
                match self.fault {
                    Fault::Timeout => return Err(FAILED),
                    Fault::LostPeer => self.connected = false,
                    Fault::Recreated => self.events = Uuid::from_u128(78),
                    _ => (),
                }
                self.inspect(Some(binding)).await
            }
        }
    }
}

async fn prepare(count: usize) -> (Kernel, Writer, Proof) {
    let mut k = Kernel::new();
    k.endpoints = count;
    let mut w = Writer::start(&mut k).await.unwrap();
    let proof = Proof {
        ticket: Ticket {
            epoch: w.epoch(),
            attempt: 1,
            start_ms: k.now,
        },
        profile: k.profile().unwrap(),
        path: k.path().await.unwrap().path,
    };
    w.handle(&mut k, Request::Prepare { proof }).await.unwrap();
    (k, w, proof)
}
fn submit(proof: Proof) -> Request {
    Request::Submit {
        proof,
        ttl_ms: 7000,
    }
}

#[tokio::test]
async fn failed_install_never_acks_and_reaping_precedes_reconciliation() {
    for fault in [
        Fault::LostPeer,
        Fault::Recreated,
        Fault::InvalidKey,
        Fault::ChangedBase,
        Fault::Expired,
        Fault::Timeout,
        Fault::Unreaped,
    ] {
        let (mut k, mut w, proof) = prepare(2).await;
        k.fault = fault;
        assert!(w.handle(&mut k, submit(proof)).await.is_err(), "{fault:?}");
        assert!(!w.guarding());
        if fault == Fault::Unreaped {
            assert!(k.fence.enter().is_err());
            assert!(w.retire(&mut k).await.is_err());
            assert!(Writer::start(&mut k).await.is_err());
            assert_eq!(k.writes.len(), 2);
            assert!(k.open); // unknown, not a fictional confirmed close
        } else {
            assert_eq!(k.writes.len(), 3);
            assert_eq!(k.writes.last(), Some(&Change::Close));
            assert!(!k.open);
            k.connected = true;
            k.fault = Fault::None;
            assert!(w.handle(&mut k, submit(proof)).await.is_err());
            assert_eq!(
                k.writes
                    .iter()
                    .filter(|w| matches!(w, Change::Install { .. }))
                    .count(),
                1
            );
        }
    }
}

#[tokio::test]
async fn replaced_wiring_requires_closed_generation_and_no_old_submit() {
    let (mut k, mut w, proof) = prepare(1).await;
    let old = w.epoch();
    let epoch = Epoch {
        generation: old.generation + 1,
        ..old
    };
    k.endpoints = 64;
    assert_eq!(
        w.handle(&mut k, Request::Close { epoch }).await,
        Ok(Receipt::Closed { epoch })
    );
    assert_eq!(
        w.handle(&mut k, Request::Inspect { epoch }).await,
        Ok(Receipt::Status { epoch, until: None })
    );
    assert!(w.handle(&mut k, submit(proof)).await.is_err());
    assert!(k.writes.iter().all(|w| *w == Change::Close));
    let mut fresh = Writer::start(&mut k).await.unwrap();
    assert_ne!(fresh.epoch().session, epoch.session);
    assert!(
        fresh
            .handle(&mut k, Request::Inspect { epoch })
            .await
            .is_err()
    );
}

#[tokio::test]
async fn timed_out_or_disconnected_close_cannot_advance_authority() {
    for fault in [Fault::LateClose, Fault::LostClose] {
        let mut startup = Kernel::new();
        startup.fault = fault;
        assert!(Writer::start(&mut startup).await.is_err());
        let (mut k, mut w, proof) = prepare(2).await;
        let old = w.epoch();
        k.fault = fault;
        let epoch = Epoch {
            generation: 1,
            ..old
        };
        assert!(w.handle(&mut k, Request::Close { epoch }).await.is_err());
        assert_eq!(w.epoch(), old);
        assert!(!w.guarding());
        assert!(!k.open);
        assert!(k.writes.len() >= 2);
        k.connected = true;
        k.fault = Fault::None;
        assert!(w.handle(&mut k, submit(proof)).await.is_err());
    }
}

#[tokio::test]
async fn a_matching_receipt_can_expire_in_the_queue() {
    let (mut k, mut w, proof) = prepare(2).await;
    let ticket = proof.ticket;
    let epoch = w.epoch();
    let pending = Receipt::Prepared { ticket };
    let request = Request::Prepare { proof };
    assert!(pending.current_for(request, ticket.start_ms + 7999));
    assert!(!pending.current_for(request, ticket.start_ms + 8000));
    let installed = w.handle(&mut k, submit(proof)).await.unwrap();
    let Receipt::Installed { until, .. } = installed else {
        panic!()
    };
    assert!(installed.current_for(submit(proof), until - 1));
    for ttl_ms in [0, 999, 3001, 9000] {
        assert!(!installed.current_for(Request::Submit { proof, ttl_ms }, until - 1));
    }
    assert!(!installed.current_for(submit(proof), until));
    let request = Request::Inspect { epoch };
    let status = w.handle(&mut k, request).await.unwrap();
    assert!(status.current_for(request, until - 1));
    assert!(!status.current_for(request, until));
    assert!(!installed.current_for(request, until - 1));
    assert!(!status.current_for(
        Request::Inspect {
            epoch: Epoch {
                generation: 1,
                ..epoch
            }
        },
        until - 1
    ));
    k.fault = Fault::Expired;
    assert!(w.handle(&mut k, request).await.is_err());
    assert!(!k.open);
    let (mut k, mut w, _) = prepare(2).await;
    k.now += 8000;
    let epoch = w.epoch();
    assert!(w.handle(&mut k, Request::Inspect { epoch }).await.is_err());
    assert!(!w.guarding());
}
